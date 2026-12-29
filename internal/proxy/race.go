package proxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"github.com/xihale/snirect/internal/logger"
	"github.com/xihale/snirect/internal/rules"
)

var (
	raceInitialHedgeDelay   = 350 * time.Millisecond
	raceAltSNIDelay         = 1500 * time.Millisecond
	raceMaxParallel         = 4
	racePerAttemptTimeout   = 4 * time.Second
	raceTotalTimeout        = 12 * time.Second
	raceMaxAltSNICandidates = 4
	raceDNSBudget           = 600 * time.Millisecond
)

type raceAttempt struct {
	ip  string
	sni string
}

type raceWin struct {
	conn *tls.Conn
	ip   string
	sni  string
}

func (s *ProxyServer) allowClientSNIFallback(clientSNI, targetSNI string) bool {
	if clientSNI == "" || clientSNI == targetSNI {
		return false
	}
	if r := s.Rules(); r != nil {
		if policy, ok := r.GetCertVerify(clientSNI); ok && len(policy.Allowed) > 0 {
			for _, pat := range policy.Allowed {
				if rules.MatchHost(pat, clientSNI) {
					return true
				}
			}
			return false
		}
	}
	return true
}

func buildRaceWaves(
	candidates []string,
	clientSNI, targetSNI string,
	preferredIP, preferredSNI string,
	hasPreferredSNI bool,
	allowAltSNI bool,
) (primary, alt []raceAttempt) {
	seen := make(map[raceAttempt]struct{}, len(candidates)*2)
	addPrimary := func(ip, sni string) {
		if ip == "" {
			return
		}
		a := raceAttempt{ip: ip, sni: sni}
		if _, ok := seen[a]; ok {
			return
		}
		seen[a] = struct{}{}
		primary = append(primary, a)
	}
	addAlt := func(ip, sni string) {
		if ip == "" || len(alt) >= raceMaxAltSNICandidates {
			return
		}
		a := raceAttempt{ip: ip, sni: sni}
		if _, ok := seen[a]; ok {
			return
		}
		seen[a] = struct{}{}
		alt = append(alt, a)
	}

	firstSNI := targetSNI
	secondSNI := clientSNI
	if allowAltSNI && hasPreferredSNI && preferredSNI == clientSNI && targetSNI != clientSNI {
		firstSNI = clientSNI
		secondSNI = targetSNI
	}

	if hasPreferredSNI && preferredIP != "" {
		if preferredSNI == clientSNI && !allowAltSNI && targetSNI != clientSNI {
			addPrimary(preferredIP, targetSNI)
		} else {
			addPrimary(preferredIP, preferredSNI)
		}
	}

	for _, ip := range candidates {
		addPrimary(ip, firstSNI)
	}
	if allowAltSNI && secondSNI != firstSNI {
		for _, ip := range candidates {
			addAlt(ip, secondSNI)
		}
	}
	return primary, alt
}

// raceFallbackConnect performs Watt++/FastGithub-style Happy-Eyeballs racing
// across multiple verified edge IPs (and, after a brief hedge delay, real-SNI
// fallback when allowed). Each candidate runs full TLS verification inside the
// race so a bad-certificate edge can never steal the win. All losing attempts
// are canceled immediately and closed cleanly.
func (s *ProxyServer) raceFallbackConnect(
	ctx context.Context,
	host, port, clientSNI, targetSNI string,
	alpnOffer []string,
	candidates []string,
	preferredIP, preferredSNI string,
	hasPreferredSNI bool,
	dialFn func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error),
) (*tls.Conn, string, error) {
	allowAlt := s.allowClientSNIFallback(clientSNI, targetSNI)
	primary, alt := buildRaceWaves(candidates, clientSNI, targetSNI, preferredIP, preferredSNI, hasPreferredSNI, allowAlt)
	if len(primary) == 0 && len(alt) == 0 {
		return nil, "", fmt.Errorf("no fallback candidates for %s", host)
	}
	if len(primary) == 0 {
		primary, alt = alt, nil
	}

	perAttempt := racePerAttemptTimeout
	if base := s.dialTimeout(); base > 0 && base < perAttempt {
		perAttempt = base
	}
	totalTimeout := raceTotalTimeout
	if deadline, ok := ctx.Deadline(); ok {
		if rem := time.Until(deadline); rem > 0 && rem < totalTimeout {
			totalTimeout = rem
		}
	}

	raceCtx, raceCancel := context.WithTimeout(ctx, totalTimeout)
	defer raceCancel()

	winCh := make(chan raceWin, 1)
	errCh := make(chan error, len(primary)+len(alt))
	var won atomic.Bool

	launch := func(att raceAttempt) {
		go func() {
			remoteAddr := net.JoinHostPort(att.ip, port)
			attemptCtx, attemptCancel := context.WithTimeout(raceCtx, perAttempt)
			defer attemptCancel()

			netConn, err := dialFn(attemptCtx, remoteAddr, perAttempt)
			if err != nil {
				logger.Upstream().Debug("race dial failed", "host", host, "addr", remoteAddr, "sni", att.sni, "error", err)
				errCh <- fmt.Errorf("dial failed to %s (sni=%q): %w", remoteAddr, att.sni, err)
				return
			}

			remoteConn := tls.Client(netConn, &tls.Config{
				ServerName:         att.sni,
				InsecureSkipVerify: true, // Verified below inside the race
				NextProtos:         alpnOffer,
				ClientSessionCache: &prefixedSessionCache{
					prefix: clientSNI + "\x00" + host + "\x00" + remoteAddr + "\x00" + att.sni + "\x00",
					inner:  s.clientSessionCache(),
				},
			})
			if err := remoteConn.HandshakeContext(attemptCtx); err != nil {
				_ = netConn.Close()
				logger.Upstream().Debug("race TLS handshake failed", "host", host, "addr", remoteAddr, "sni", att.sni, "error", err)
				errCh <- fmt.Errorf("remote handshake failed to %s (sni=%q): %w", remoteAddr, att.sni, err)
				return
			}

			if !s.verifyServerCert(remoteConn, clientSNI, att.sni) {
				_ = remoteConn.Close()
				logger.Upstream().Debug("race cert rejected", "host", host, "addr", remoteAddr, "sni", att.sni)
				errCh <- fmt.Errorf("upstream certificate rejected for %s (sni=%q)", remoteAddr, att.sni)
				return
			}

			if !won.CompareAndSwap(false, true) {
				_ = remoteConn.Close()
				return
			}
			select {
			case winCh <- raceWin{conn: remoteConn, ip: att.ip, sni: att.sni}:
			case <-raceCtx.Done():
				_ = remoteConn.Close()
			}
		}()
	}

	nextPrimary := 0
	nextAlt := 0
	inFlight := 0
	hedged := false
	altEnabled := false

	startNext := func() bool {
		if nextPrimary < len(primary) {
			launch(primary[nextPrimary])
			nextPrimary++
			inFlight++
			return true
		}
		if altEnabled && nextAlt < len(alt) {
			launch(alt[nextAlt])
			nextAlt++
			inFlight++
			return true
		}
		return false
	}

	fillSlots := func() {
		for inFlight < raceMaxParallel {
			if !startNext() {
				break
			}
		}
	}

	// Start only the #1 candidate first so healthy preferred routes never
	// spam extra empty-SNI handshakes (mitigates Fastly/GFW rate tarpits).
	startNext()

	hedgeTimer := time.NewTimer(raceInitialHedgeDelay)
	defer hedgeTimer.Stop()
	hedgeCh := hedgeTimer.C

	var altTimer *time.Timer
	var altCh <-chan time.Time
	if len(alt) > 0 {
		altTimer = time.NewTimer(raceAltSNIDelay)
		defer altTimer.Stop()
		altCh = altTimer.C
	}

	var lastErr error
	for {
		// Always check for an already-delivered winner before exiting on timeout.
		select {
		case w := <-winCh:
			RecordWorkingRoute(host, w.ip, w.sni)
			logger.Upstream().Debug("race winner selected", "host", host, "ip", w.ip, "sni", w.sni)
			return w.conn, w.sni, nil
		default:
		}

		if inFlight == 0 && nextPrimary >= len(primary) {
			if len(alt) > 0 && !altEnabled {
				altEnabled = true
				altCh = nil
				fillSlots()
			}
			if inFlight == 0 && (!altEnabled || nextAlt >= len(alt)) {
				if lastErr == nil {
					lastErr = fmt.Errorf("all fallback IPs failed for %s", host)
				}
				return nil, "", lastErr
			}
		}

		select {
		case w := <-winCh:
			RecordWorkingRoute(host, w.ip, w.sni)
			logger.Upstream().Debug("race winner selected", "host", host, "ip", w.ip, "sni", w.sni)
			return w.conn, w.sni, nil

		case err := <-errCh:
			inFlight--
			lastErr = err
			if !hedged && nextPrimary < len(primary) {
				// First candidate failed quickly; escalate immediately.
				hedged = true
				hedgeCh = nil
			}
			if hedged || altEnabled {
				fillSlots()
			} else if inFlight == 0 {
				startNext()
			}

		case <-hedgeCh:
			hedged = true
			hedgeCh = nil
			fillSlots()

		case <-altCh:
			altEnabled = true
			altCh = nil
			fillSlots()

		case <-raceCtx.Done():
			select {
			case w := <-winCh:
				RecordWorkingRoute(host, w.ip, w.sni)
				return w.conn, w.sni, nil
			default:
			}
			if lastErr != nil {
				return nil, "", lastErr
			}
			return nil, "", raceCtx.Err()
		}
	}
}
