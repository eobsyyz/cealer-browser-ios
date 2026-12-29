package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/rules"
)

func TestFallbackIPsForHost(t *testing.T) {
	ClearPreferredIPs()
	t.Cleanup(ClearPreferredIPs)

	cands := FallbackIPsForHost("github.com", "20.27.177.113")
	if len(cands) < 3 {
		t.Fatalf("expected >= 3 fallback candidates for github.com, got %v", cands)
	}
	if cands[0] != "20.27.177.113" {
		t.Fatalf("expected primary IP first, got %v", cands)
	}

	// Ensure no duplicates.
	seen := map[string]bool{}
	for _, ip := range cands {
		if seen[ip] {
			t.Fatalf("duplicate IP %s in %v", ip, cands)
		}
		seen[ip] = true
	}

	// Recording a winning IP promotes it to index 0.
	RecordWorkingIP("github.com", "140.82.113.4")
	promoted := FallbackIPsForHost("github.com", "20.27.177.113")
	if promoted[0] != "140.82.113.4" {
		t.Fatalf("expected winning IP promoted first, got %v", promoted)
	}

	// RecordWorkingRoute caches both IP and SNI.
	RecordWorkingRoute("github.com", "140.82.114.3", "github.com")
	prefIP, prefSNI, ok := PreferredRoute("github.com")
	if !ok || prefIP != "140.82.114.3" || prefSNI != "github.com" {
		t.Fatalf("unexpected preferred route: ok=%v ip=%q sni=%q", ok, prefIP, prefSNI)
	}

	// GitHub (including alive/collector/status/docs), X, t.co, twimg, and Google/Gemini/OAuth/ccTLDs all have pools.
	for _, h := range []string{
		"github.com", "api.github.com", "codeload.github.com", "alive.github.com", "collector.github.com",
		"githubstatus.com", "docs.github.com", "github.githubassets.com",
		"x.com", "api.x.com", "t.co", "pbs.twimg.com", "i.pximg.net",
		"gemini.google.com", "accounts.google.com", "oauth2.googleapis.com", "lh3.googleusercontent.com", "mail.google.com",
		"www.google.co.jp", "www.google.com.tw", "www.google.com.sg", "www.google.co.uk", "recaptcha.net", "g.co", "goo.gl",
	} {
		if got := FallbackIPsForHost(h, ""); len(got) == 0 {
			t.Fatalf("expected fallback pool for %s", h)
		}
	}
	for _, ip := range FallbackIPsForHost("x.com", "") {
		if ip == "146.75.33.140" {
			t.Fatalf("146.75.33.140 (Reddit Fastly leaf) must not be in x.com pool")
		}
	}
	for _, ip := range FallbackIPsForHost("collector.github.com", "") {
		if ip != "140.82.114.26" {
			t.Fatalf("collector.github.com must stay pinned to 140.82.114.26 (got %s)", ip)
		}
	}

	if got := FallbackIPsForHost("example.invalid", ""); got != nil {
		t.Fatalf("expected nil pool for unknown host, got %v", got)
	}

	ClearPreferredIPs()
	afterClear := FallbackIPsForHost("github.com", "20.27.177.113")
	if afterClear[0] != "20.27.177.113" {
		t.Fatalf("expected primary IP restored after clear, got %v", afterClear)
	}
	if _, _, ok := PreferredRoute("github.com"); ok {
		t.Fatalf("expected preferred route cleared")
	}
}

func testSelfSignedTLSConfig(t *testing.T, dnsName string) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"http/1.1"},
	}
}

func serveOneShotTLS(t *testing.T, tlsCfg *tls.Config, rejectEmptySNI bool, seenSNIs *[]string, mu *sync.Mutex) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				cfg := tlsCfg.Clone()
				cfg.GetConfigForClient = func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
					if mu != nil && seenSNIs != nil {
						mu.Lock()
						*seenSNIs = append(*seenSNIs, hi.ServerName)
						mu.Unlock()
					}
					if rejectEmptySNI && hi.ServerName == "" {
						return nil, errors.New("empty SNI rejected")
					}
					return nil, nil
				}
				tc := tls.Server(c, cfg)
				if err := tc.Handshake(); err != nil {
					return
				}
				buf := make([]byte, 1)
				_, _ = tc.Read(buf)
			}(raw)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		<-done
	}
}

func TestRaceFallbackConnect_ConcurrentAndSNIFallback(t *testing.T) {
	ClearPreferredIPs()
	t.Cleanup(ClearPreferredIPs)

	origHedge, origAlt, origAttempt, origTotal := raceInitialHedgeDelay, raceAltSNIDelay, racePerAttemptTimeout, raceTotalTimeout
	raceInitialHedgeDelay = 30 * time.Millisecond
	raceAltSNIDelay = 120 * time.Millisecond
	racePerAttemptTimeout = 500 * time.Millisecond
	raceTotalTimeout = 2 * time.Second
	t.Cleanup(func() {
		raceInitialHedgeDelay, raceAltSNIDelay, racePerAttemptTimeout, raceTotalTimeout = origHedge, origAlt, origAttempt, origTotal
	})

	r := &rules.Rules{
		AlterHostname: map[string]string{"github.com": ""},
		CertVerify:    map[string]interface{}{"github.com": false},
	}
	r.Init()
	cfg := &config.Config{CheckHostname: "loose"}
	ps := NewProxyServer(cfg, r, nil, nil)

	goodCfg := testSelfSignedTLSConfig(t, "github.com")
	var mu sync.Mutex
	var seenSNIs []string
	goodAddr, stopGood := serveOneShotTLS(t, goodCfg, true, &seenSNIs, &mu)
	defer stopGood()

	var slowDials atomic.Int32
	dialFn := func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
		ip, _, _ := net.SplitHostPort(addr)
		if ip == "192.0.2.1" {
			// Blackholed IP: waits until canceled.
			slowDials.Add(1)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		if ip == "192.0.2.2" {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", goodAddr)
		}
		return nil, errors.New("unreachable")
	}

	conn, usedSNI, err := ps.raceFallbackConnect(
		context.Background(),
		"github.com", "443", "github.com", "",
		[]string{"http/1.1"},
		[]string{"192.0.2.1", "192.0.2.2"},
		"", "", false,
		dialFn,
	)
	if err != nil {
		t.Fatalf("expected real-SNI fallback to win race, got err: %v", err)
	}
	_ = conn.Close()

	if usedSNI != "github.com" {
		t.Fatalf("expected winning SNI to be github.com, got %q", usedSNI)
	}
	if slowDials.Load() == 0 {
		t.Fatalf("expected blackholed IP to be dialed first")
	}
	prefIP, prefSNI, ok := PreferredRoute("github.com")
	if !ok || prefIP != "192.0.2.2" || prefSNI != "github.com" {
		t.Fatalf("expected winning route cached (192.0.2.2, github.com), got ok=%v ip=%q sni=%q", ok, prefIP, prefSNI)
	}
	mu.Lock()
	joined := strings.Join(seenSNIs, ",")
	mu.Unlock()
	if !strings.Contains(joined, "github.com") {
		t.Fatalf("expected server to observe real SNI github.com, saw %q", joined)
	}
}

func TestBuildRaceWaves_PromotesPreferredRealSNI(t *testing.T) {
	primary, alt := buildRaceWaves(
		[]string{"140.82.114.3", "20.205.243.166"},
		"github.com", "",
		"20.205.243.166", "github.com",
		true, true,
	)
	if len(primary) == 0 || primary[0].ip != "20.205.243.166" || primary[0].sni != "github.com" {
		t.Fatalf("expected preferred real-SNI route first, got %+v", primary)
	}
	if len(alt) == 0 || alt[0].sni != "" {
		t.Fatalf("expected empty-SNI fallback in alt wave, got %+v", alt)
	}
}

