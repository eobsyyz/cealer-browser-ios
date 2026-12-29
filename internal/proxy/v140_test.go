package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/cert"
	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/rules"
)

func TestTLSRecordSplitConn_SplitsInsideSNI(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()

	var records [][]byte
	done := make(chan struct{})
	go func() {
		defer close(done)
		hdr := make([]byte, 5)
		for {
			if _, err := io.ReadFull(c2, hdr); err != nil {
				return
			}
			l := int(hdr[3])<<8 | int(hdr[4])
			body := make([]byte, l)
			if _, err := io.ReadFull(c2, body); err != nil {
				return
			}
			rec := append(append([]byte(nil), hdr...), body...)
			records = append(records, rec)
		}
	}()

	splitConn := NewTLSRecordSplitConn(c1)
	splitConn.delay = 1 * time.Millisecond
	tc := tls.Client(splitConn, &tls.Config{ServerName: "api.github.com"})
	_ = tc.SetDeadline(time.Now().Add(200 * time.Millisecond))
	// Handshake will time out because peer only captures records; that's expected.
	_ = tc.Handshake()
	_ = c1.Close()
	<-done

	if len(records) < 2 {
		t.Fatalf("expected ClientHello split into >= 2 TLS records, got %d", len(records))
	}
	if records[0][0] != 0x16 || records[1][0] != 0x16 {
		t.Fatalf("expected handshake record type 0x16, got %#x / %#x", records[0][0], records[1][0])
	}
	p1 := records[0][5:]
	p2 := records[1][5:]
	joined := append(append([]byte(nil), p1...), p2...)
	if !bytes.Contains(joined, []byte("api.github.com")) {
		t.Fatalf("reassembled ClientHello missing SNI hostname")
	}
	if bytes.Contains(p1, []byte("api.github.com")) || bytes.Contains(p2, []byte("api.github.com")) {
		t.Fatalf("expected SNI hostname to be split across the two records")
	}
}

func TestMITMClientFirst_Returns502OnUpstreamFailure_AndDiagVirtualHost(t *testing.T) {
	tmp := t.TempDir()
	cm, err := cert.NewCertificateManager(filepath.Join(tmp, "ca.crt"), filepath.Join(tmp, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	r := &rules.Rules{
		AlterHostname: map[string]string{"dead.example.com": ""},
		CertVerify:    map[string]interface{}{"dead.example.com": false},
	}
	r.Init()
	cfg := &config.Config{
		CheckHostname: "loose",
		Timeout:       config.TimeoutConfig{Dial: 5, DNS: 2},
		Server:        config.ServerConfig{Address: "127.0.0.1", Port: 0, PACHost: "127.0.0.1", BufferSize: 32768},
	}
	ps := NewProxyServer(cfg, r, cm, &mockResolver{
		resolveFunc: func(context.Context, string, net.IP) (string, error) {
			return "", errors.New("simulated upstream DNS failure")
		},
	})
	ps.dialOutboundOverride = func(context.Context, string, time.Duration) (net.Conn, error) {
		return nil, errors.New("simulated upstream refused")
	}
	if err := ps.Listen(); err != nil {
		t.Fatal(err)
	}
	go ps.Serve()
	defer ps.Shutdown(context.Background())

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(cm.GetRootCACertPEM())
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", cfg.Server.Port))
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: pool, NextProtos: []string{"h2", "http/1.1"}},
		},
	}

	// 1. Upstream failure must return 502 Bad Gateway AFTER client TLS handshake succeeds (NOT -1200).
	resp, err := client.Get("https://dead.example.com/hello")
	if err != nil {
		t.Fatalf("expected HTTP 502 response instead of TLS error, got: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway, got %d (%s)", resp.StatusCode, string(body))
	}
	if !strings.Contains(string(body), "simulated upstream DNS failure") {
		t.Fatalf("expected real upstream error in 502 body, got %s", string(body))
	}

	// 2. diag.cealer.local/ping returns 200 OK with 180-day leaf + [leaf, root] chain + http/1.1 ALPN.
	pingResp, err := client.Get("https://diag.cealer.local/ping")
	if err != nil {
		t.Fatalf("diag /ping failed: %v", err)
	}
	pingBody, _ := io.ReadAll(pingResp.Body)
	pingResp.Body.Close()
	if pingResp.StatusCode != 200 || !strings.Contains(string(pingBody), `"alpn":"http/1.1"`) {
		t.Fatalf("unexpected /ping response: %d %s", pingResp.StatusCode, string(pingBody))
	}
	probe := SnapshotLocalMITMProbe()
	if probe.LeafValidDays < 170 || probe.LeafValidDays > 181 || !probe.HasSAN || !probe.HasEKU || probe.ChainLen != 2 {
		t.Fatalf("unexpected local MITM leaf info: %+v", probe)
	}

	// 3. diag.cealer.local/cookies returns 2 separate Set-Cookie headers.
	cookieResp, err := client.Get("https://diag.cealer.local/cookies")
	if err != nil {
		t.Fatalf("diag /cookies failed: %v", err)
	}
	cookieResp.Body.Close()
	if len(cookieResp.Header.Values("Set-Cookie")) != 2 {
		t.Fatalf("expected 2 Set-Cookie headers, got %v", cookieResp.Header.Values("Set-Cookie"))
	}
}

func TestWriteHTTPResponsePreserveMulti_StripsAltSvcAndKeepsAllCookies(t *testing.T) {
	hdr := make(http.Header)
	hdr.Add("Set-Cookie", "SID=a; Path=/")
	hdr.Add("Set-Cookie", "HSID=b; Path=/")
	hdr.Add("Set-Cookie", "SSID=c; Path=/")
	hdr.Set("Alt-Svc", `h3=":443"; ma=2592000`)
	resp := &http.Response{
		Status:        "200 OK",
		StatusCode:    200,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        hdr,
		ContentLength: 0,
		Body:          io.NopCloser(strings.NewReader("")),
	}
	var buf bytes.Buffer
	if err := writeHTTPResponsePreserveMulti(&buf, resp); err != nil {
		t.Fatal(err)
	}
	parsed, err := http.ReadResponse(bufio.NewReader(&buf), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer parsed.Body.Close()
	if len(parsed.Header.Values("Set-Cookie")) != 3 {
		t.Fatalf("expected 3 Set-Cookie headers preserved, got %v", parsed.Header.Values("Set-Cookie"))
	}
	if parsed.Header.Get("Alt-Svc") != "" {
		t.Fatalf("expected Alt-Svc stripped, got %q", parsed.Header.Get("Alt-Svc"))
	}
}

func TestStickyGFEIP_AndGoogleDomains(t *testing.T) {
	ResetStickyGFEIP()
	t.Cleanup(ResetStickyGFEIP)

	pool := []string{"64.233.160.142", "66.102.1.84", "66.102.1.117"}
	if got := GetStickyGFEIP(pool); got != "64.233.160.142" {
		t.Fatalf("expected initial sticky IP pool[0], got %s", got)
	}
	RecordStickyGFELatency("64.233.160.142", 120*time.Millisecond)
	RecordStickyGFELatency("66.102.1.84", 40*time.Millisecond)
	if got := GetStickyGFEIP(pool); got != "66.102.1.84" {
		t.Fatalf("expected lower-latency sticky IP 66.102.1.84, got %s", got)
	}
	rotated := RotateStickyGFEIP(pool, "66.102.1.84")
	if rotated != "66.102.1.117" {
		t.Fatalf("expected rotation to 66.102.1.117, got %s", rotated)
	}

	r, err := rules.LoadRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{
		"accounts.youtube.com", "waa-pa.clients6.google.com", "clients1.google.com", "clients6.google.com",
		"ogs.google.com", "play.google.com", "myaccount.google.com", "gds.google.com",
		"apis.google.com", "content.googleapis.com", "csp.withgoogle.com", "gvt1.com", "gvt2.com", "gvt3.com",
		"lh3.ggpht.com", "www.recaptcha.net",
	} {
		sni, ok := r.GetAlterHostname(h)
		if !ok || sni != "g.cn" {
			t.Fatalf("expected %s -> SNI g.cn, got ok=%v sni=%q", h, ok, sni)
		}
		if !isGFEHost(h) {
			t.Fatalf("expected isGFEHost(%s) == true", h)
		}
	}
}
