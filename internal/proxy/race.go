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
	ip          string
	sni         string
	recordSplit bool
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
	return buildRaceWavesForHost("", candidates, clientSNI, targetSNI, preferredIP, preferredSNI, hasPreferredSNI, allowAltSNI)
}

func buildRaceWavesForHost(
	host string,
	candidates []string,
	clientSNI, targetSNI string,
	preferredIP, preferredSNI string,
	hasPreferredSNI bool,
	allowAltSNI bool,
) (primary, alt []raceAttempt) {
	seen := make(map[raceAttempt]struct{}, len(candidates)*2)
	addPrimary := func(ip, sni string, split bool) {
		if ip == "" {
			return
		}
		a := raceAttempt{ip: ip, sni: sni, recordSplit: split}
		if _, ok := seen[a]; ok {
			return
		}
		seen[a] = struct{}{}
		primary = append(primary, a)
	}
	addAlt := func(ip, sni string, split bool) {
		if ip == "" || len(alt) >= raceMaxAltSNICandidates {
			return
		}
		a := raceAttempt{ip: ip, sni: sni, recordSplit: split}
		if _, ok := seen[a]; ok {
			return
		}
		seen[a] = struct{}{}
		alt = append(alt, a)
	}

	// GitHub web/API/static hosts: ALWAYS prefer real SNI + TLSRecordSplitConn first.
	// Fall back to empty SNI only if all record-split attempts fail.
	if isGitHubRecordSplitHost(host) && clientSNI != "" {
		if hasPreferredSNI && preferredIP != "" && preferredSNI == clientSNI {
			addPrimary(preferredIP, clientSNI, true)
		}
		for _, ip := range candidates {
			addPrimary(ip, clientSNI, true)
		}
		for _, ip := range candidates {
			addAlt(ip, "", false)
		}
		return primary, alt
	}

	firstSNI := targetSNI
	secondSNI := clientSNI
	if allowAltSNI && hasPreferredSNI && preferredSNI == clientSNI && targetSNI != clientSNI {
		firstSNI = clientSNI
		secondSNI = targetSNI
	}

	if hasPreferredSNI && preferredIP != "" {
		if preferredSNI == clientSNI && !allowAltSNI && targetSNI != clientSNI {
			addPrimary(preferredIP, targetSNI, false)
		} else {
			addPrimary(preferredIP, preferredSNI, false)
		}
	}

	for _, ip := range candidates {
		addPrimary(ip, firstSNI, false)
	}
	if allowAltSNI && secondSNI != firstSNI {
		for _, ip := range candidates {
			addAlt(ip, secondSNI, false)
		}
	}
	return primary, alt
}

// raceFallbackConnect performs Happy-Eyeballs racing across verified edge IPs.
// For GitHub primary hosts, it uses real SNI + TLSRecordSplitConn first.
// For GFE hosts, it uses the Sticky GFE IP first and only rotates on failure.
// Every candidate runs full TLS cert verification inside the race so a bad-cert
// edge can never steal the win. All losing attempts are canceled and closed.
func (s *ProxyServer) raceFallbackConnect(
	ctx context.Context,
	host, port, clientSNI, targetSNI string,
	alpnOffer []string,
	candidates []string,
	preferredIP, preferredSNI string,
	hasPreferredSNI bool,
	dialFn func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error),
) (*tls.Conn, string, error) {
	isGFE := isGFEHost(host)
	if isGFE {
		sticky := GetStickyGFEIP(gfeIPPool)
		if sticky != "" {
			preferredIP = sticky
			preferredSNI = targetSNI
			hasPreferredSNI = true
			// Put sticky IP strictly first without shuffling other GFE IPs unless sticky fails.
			ordered := make([]string, 0, len(candidates)+1)
			ordered = append(ordered, sticky)
			for _, ip := range candidates {
				if ip != sticky {
					ordered = append(ordered, ip)
				}
			}
			candidates = ordered
		}
	}

	allowAlt := s.allowClientSNIFallback(clientSNI, targetSNI)
	if isGFE {
		// GFE must stay on SNI=g.cn (real SNI is blocked in CN).
		allowAlt = false
	}
	primary, alt := buildRaceWavesForHost(host, candidates, clientSNI, targetSNI, preferredIP, preferredSNI, hasPreferredSNI, allowAlt)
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
			start := time.Now()
			remoteAddr := net.JoinHostPort(att.ip, port)
			attemptCtx, attemptCancel := context.WithTimeout(raceCtx, perAttempt)
			defer attemptCancel()

			netConn, err := dialFn(attemptCtx, remoteAddr, perAttempt)
			if err != nil {
				logger.Upstream().Debug("race dial failed", "host", host, "addr", remoteAddr, "sni", att.sni, "split", att.recordSplit, "error", err)
				if isGFE {
					RotateStickyGFEIP(gfeIPPool, att.ip)
				}
				errCh <- fmt.Errorf("dial failed to %s (sni=%q): %w", remoteAddr, att.sni, err)
				return
			}
			tuneOutboundTCPSocket(netConn, isMediaCDNHost(host))

			var wireConn net.Conn = netConn
			if att.recordSplit {
				wireConn = NewTLSRecordSplitConn(netConn)
			}

			remoteConn := tls.Client(wireConn, &tls.Config{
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
				logger.Upstream().Debug("race TLS handshake failed", "host", host, "addr", remoteAddr, "sni", att.sni, "split", att.recordSplit, "error", err)
				if isGFE {
					RotateStickyGFEIP(gfeIPPool, att.ip)
				}
				errCh <- fmt.Errorf("remote handshake failed to %s (sni=%q): %w", remoteAddr, att.sni, err)
				return
			}

			if !s.verifyServerCert(remoteConn, clientSNI, att.sni) {
				_ = remoteConn.Close()
				logger.Upstream().Debug("race cert rejected", "host", host, "addr", remoteAddr, "sni", att.sni, "split", att.recordSplit)
				errCh <- fmt.Errorf("upstream certificate rejected for %s (sni=%q)", remoteAddr, att.sni)
				return
			}

			if isGFE {
				RecordStickyGFELatency(att.ip, time.Since(start))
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

	isMedia := isMediaCDNHost(host)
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
		// For GFE sticky mode, keep trying sequentially unless sticky failed so we don't flip geo-IP.
		maxPar := raceMaxParallel
		if isGFE {
			maxPar = 1
		} else if isMedia {
			maxPar = 6
		}
		for inFlight < maxPar {
			if !startNext() {
				break
			}
		}
	}

	// Start only #1 first (lowest-latency sticky IP for GFE, preferred/APAC for GitHub).
	startNext()

	hedgeDelay := raceInitialHedgeDelay
	if isMedia && hedgeDelay > 120*time.Millisecond {
		hedgeDelay = 120 * time.Millisecond
	}
	hedgeTimer := time.NewTimer(hedgeDelay)
	defer hedgeTimer.Stop()
	hedgeCh := hedgeTimer.C
	if isGFE {
		hedgeCh = nil // Only rotate GFE IP on real failure (or /sorry/index)
	}

	var altTimer *time.Timer
	var altCh <-chan time.Time
	if len(alt) > 0 {
		altDelay := raceAltSNIDelay
		if isMedia && altDelay > 500*time.Millisecond {
			altDelay = 500 * time.Millisecond
		}
		altTimer = time.NewTimer(altDelay)
		defer altTimer.Stop()
		altCh = altTimer.C
	}

	var lastErr error
	for {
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
			if !isGFE && !hedged && nextPrimary < len(primary) {
				hedged = true
				hedgeCh = nil
			}
			if hedged || altEnabled || isGFE {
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
