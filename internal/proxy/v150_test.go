package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/cert"
	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/rules"
)

func v150TestConfig() *config.Config {
	return &config.Config{
		CheckHostname: "loose",
		Timeout:       config.TimeoutConfig{Dial: 5, DNS: 2},
		Server:        config.ServerConfig{Address: "127.0.0.1", Port: 0, PACHost: "127.0.0.1", BufferSize: 32768},
	}
}

func TestV150_PreferFixedPortAndCountingListener(t *testing.T) {
	cfg := v150TestConfig()

	ps := NewProxyServer(cfg, &rules.Rules{}, nil, nil)
	ps.SetPreferFixedPort(true)
	if err := ps.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ps.Shutdown(context.Background())

	if cfg.Server.Port < 18080 || cfg.Server.Port > 18099 {
		t.Fatalf("expected preferred fixed port in [18080,18099], got %d", cfg.Server.Port)
	}

	go ps.Serve()
	before := TotalAcceptedConns()

	conn, err := net.DialTimeout("tcp", ps.listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	_ = conn.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if TotalAcceptedConns() > before {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected TotalAcceptedConns() > %d, got %d", before, TotalAcceptedConns())
}

func TestV150_ClassifyRuleGroupAndRecordSplitCoverage(t *testing.T) {
	cases := []struct {
		host string
		want string
	}{
		{"diag.cealer.local", "LOCAL_DIAG"},
		{"github.com", "GITHUB_PRIMARY"},
		{"api.github.com", "GITHUB_PRIMARY"},
		{"education.github.com", "GITHUB_PRIMARY"},
		{"status.github.com", "GITHUB_PRIMARY"},
		{"github.githubassets.com", "GITHUB_FASTLY_STATIC"},
		{"raw.githubusercontent.com", "GITHUB_FASTLY_STATIC"},
		{"avatars.githubusercontent.com", "GITHUB_FASTLY_STATIC"},
		{"accounts.google.com", "GOOGLE_GFE"},
		{"accounts.youtube.com", "GOOGLE_GFE"},
		{"waa-pa.clients6.google.com", "GOOGLE_GFE"},
		{"gemini.google.com", "GOOGLE_GFE"},
		{"x.com", "X_TWITTER"},
		{"example.org", "CUSTOM_OR_OTHER"},
	}
	for _, tc := range cases {
		if got := classifyRuleGroup(tc.host); got != tc.want {
			t.Errorf("classifyRuleGroup(%q) = %q, want %q", tc.host, got, tc.want)
		}
	}

	for _, h := range []string{"github.com", "github.githubassets.com", "raw.githubusercontent.com", "education.github.com", "status.github.com"} {
		if !isGitHubRecordSplitHost(h) {
			t.Errorf("expected isGitHubRecordSplitHost(%q) == true", h)
		}
	}
}

func TestV150_AppendRawConnect_ConcurrentUniqueIDs(t *testing.T) {
	var wg sync.WaitGroup
	updates := make([]func(func(*RawConnectEvent)), 60)
	for i := range updates {
		updates[i] = AppendRawConnect("same.example:443")
	}
	for i, fn := range updates {
		wg.Add(1)
		go func(idx int, update func(func(*RawConnectEvent))) {
			defer wg.Done()
			update(func(ev *RawConnectEvent) {
				ev.HTTPStatus = 200 + idx
				ev.Mode = "MITM"
			})
		}(i, fn)
	}
	wg.Wait()

	_, ring := SnapshotRawConnectRing(25)
	if len(ring) != 25 {
		t.Fatalf("expected 25 ring entries, got %d", len(ring))
	}
	last := ring[len(ring)-1]
	if last.Mode != "MITM" || last.HTTPStatus != 259 {
		t.Fatalf("expected last entry updated to MITM/259, got mode=%q status=%d", last.Mode, last.HTTPStatus)
	}
}

func TestV150_ConnectRawTrace_LocalDiagAndDirectTunnel(t *testing.T) {
	tmp := t.TempDir()
	cm, err := cert.NewCertificateManager(filepath.Join(tmp, "ca.crt"), filepath.Join(tmp, "ca.key"))
	if err != nil {
		t.Fatalf("NewCertificateManager: %v", err)
	}
	cfg := v150TestConfig()
	r := &rules.Rules{}
	r.Init()

	ps := NewProxyServer(cfg, r, cm, &mockResolver{
		resolveFunc: func(context.Context, string, net.IP) (string, error) {
			return "127.0.0.1", nil
		},
	})
	if err := ps.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ps.Shutdown(context.Background())
	go ps.Serve()

	// 1) Local diagnostic CONNECT -> LOCAL_DIAG / 200
	conn, err := net.DialTimeout("tcp", ps.listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("CONNECT diag.cealer.local:443 HTTP/1.1\r\nHost: diag.cealer.local:443\r\n\r\n"))
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT diag failed: resp=%v err=%v", resp, err)
	}
	tc := tls.Client(conn, &tls.Config{
		ServerName:         "diag.cealer.local",
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
	})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("tls handshake diag: %v", err)
	}
	if alpn := tc.ConnectionState().NegotiatedProtocol; alpn != "http/1.1" {
		t.Fatalf("expected ALPN http/1.1, got %q", alpn)
	}
	_, _ = tc.Write([]byte("GET /ping HTTP/1.1\r\nHost: diag.cealer.local\r\nConnection: close\r\n\r\n"))
	hResp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil || hResp.StatusCode != 200 {
		t.Fatalf("GET /ping failed: resp=%v err=%v", hResp, err)
	}
	_ = tc.Close()

	// 2) Verify raw_connect_ring captured LOCAL_DIAG entry with HTTP 200
	deadline := time.Now().Add(2 * time.Second)
	foundDiag := false
	for time.Now().Before(deadline) {
		_, ring := SnapshotRawConnectRing(25)
		for i := len(ring) - 1; i >= 0; i-- {
			ev := ring[i]
			if ev.HostPort == "diag.cealer.local:443" && ev.Mode == "LOCAL_DIAG" && ev.MatchedRule == "LOCAL_DIAG" && ev.HTTPStatus == 200 {
				foundDiag = true
				break
			}
		}
		if foundDiag {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !foundDiag {
		t.Fatalf("did not find LOCAL_DIAG entry with status 200 in raw_connect_ring")
	}

	// 3) Confirm directTunnelWithTrace records dial failure for unmatched host
	ps.dialOutboundOverride = func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
		return nil, context.DeadlineExceeded
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	upd := AppendRawConnect("unmatched-test.invalid:443")
	upd(func(ev *RawConnectEvent) { ev.Mode = "TUNNEL_DIRECT"; ev.MatchedRule = "NONE" })
	ps.directTunnelWithTrace(context.Background(), c2, "unmatched-test.invalid", "443", upd)

	_, ring := SnapshotRawConnectRing(25)
	foundDirectErr := false
	for i := len(ring) - 1; i >= 0; i-- {
		ev := ring[i]
		if ev.HostPort == "unmatched-test.invalid:443" && ev.Mode == "TUNNEL_DIRECT" && strings.Contains(ev.UpstreamErr, "deadline exceeded") {
			foundDirectErr = true
			break
		}
	}
	if !foundDirectErr {
		t.Fatalf("expected TUNNEL_DIRECT entry with UpstreamErr in raw_connect_ring, got %+v", ring)
	}
}

func TestV150_TLSRecordSplitConn_CloseWrite(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 16)
		_, _ = c.Read(buf)
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer raw.Close()
	sc := NewTLSRecordSplitConn(raw)
	if err := sc.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite failed: %v", err)
	}
	<-done
}
