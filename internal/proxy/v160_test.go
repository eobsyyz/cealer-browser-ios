package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/cert"
	"github.com/xihale/snirect/internal/rules"
)

func TestV160_UnifiedRSA2048CertChainAndDiagnosticExport(t *testing.T) {
	tmpDir := t.TempDir()
	cm, err := cert.NewCertificateManager(
		filepath.Join(tmpDir, "rootCA.crt"),
		filepath.Join(tmpDir, "rootCA.key"),
	)
	if err != nil {
		t.Fatalf("NewCertificateManager: %v", err)
	}

	rootRSA, ok := cm.RootCert.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("expected RSA Root CA public key, got %T", cm.RootCert.PublicKey)
	}
	if rootRSA.N.BitLen() != 2048 {
		t.Fatalf("expected 2048-bit Root CA, got %d", rootRSA.N.BitLen())
	}
	if len(cm.RootCert.SubjectKeyId) == 0 {
		t.Fatalf("expected non-empty Root CA SubjectKeyId")
	}

	leafDER, _, err := cm.SignLeafCert([]string{"github.com", "*.github.com"})
	if err != nil {
		t.Fatalf("SignLeafCert: %v", err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}

	leafRSA, ok := leaf.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("expected RSA leaf public key matching RSA Root CA, got %T", leaf.PublicKey)
	}
	if leafRSA.N.BitLen() != 2048 {
		t.Fatalf("expected 2048-bit leaf key, got %d", leafRSA.N.BitLen())
	}
	if leaf.SignatureAlgorithm != x509.SHA256WithRSA {
		t.Fatalf("expected SHA256WithRSA signature algorithm, got %v", leaf.SignatureAlgorithm)
	}
	if leaf.Subject.CommonName != "github.com" {
		t.Fatalf("expected Subject.CommonName=github.com, got %q", leaf.Subject.CommonName)
	}
	if len(leaf.SubjectKeyId) == 0 {
		t.Fatalf("expected non-empty leaf SubjectKeyId")
	}
	if !bytes.Equal(leaf.AuthorityKeyId, cm.RootCert.SubjectKeyId) {
		t.Fatalf("expected leaf AuthorityKeyId (%x) == Root SubjectKeyId (%x)", leaf.AuthorityKeyId, cm.RootCert.SubjectKeyId)
	}
	wantKU := x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	if leaf.KeyUsage&wantKU != wantKU {
		t.Fatalf("expected leaf KeyUsage to include DigitalSignature|KeyEncipherment, got %v", leaf.KeyUsage)
	}

	roots := x509.NewCertPool()
	roots.AddCert(cm.RootCert)
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName: "github.com",
		Roots:   roots,
		KeyUsages: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
		},
	}); err != nil {
		t.Fatalf("leaf verify against Root CA failed: %v", err)
	}

	expLeafDER, expRootDER, rootSHA256Hex, err := cm.ExportDiagnosticLeafDER("accounts.google.com")
	if err != nil {
		t.Fatalf("ExportDiagnosticLeafDER: %v", err)
	}
	if len(expLeafDER) == 0 || len(expRootDER) == 0 {
		t.Fatalf("expected non-empty exported DERs (leaf=%d root=%d)", len(expLeafDER), len(expRootDER))
	}
	sum := sha256.Sum256(expRootDER)
	wantHex := hex.EncodeToString(sum[:])
	if len(rootSHA256Hex) != 64 || rootSHA256Hex != wantHex {
		t.Fatalf("expected 64-char SHA-256 hex %q, got %q", wantHex, rootSHA256Hex)
	}
}

func TestV160_InspectConnAndRawConnectByteTelemetry(t *testing.T) {
	c1, c2 := net.Pipe()
	ic := NewInspectConn(c1)

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer c2.Close()
		_, _ = c2.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x0b, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k'})
		buf := make([]byte, 16)
		_, _ = c2.Read(buf)
		_, _ = c2.Write([]byte{0xde, 0xad, 0xbe, 0xef})
	}()

	r1 := make([]byte, 32)
	n, err := ic.Read(r1)
	if err != nil || n != 16 {
		t.Fatalf("first read: n=%d err=%v", n, err)
	}
	if _, err := ic.Write([]byte("pong!")); err != nil {
		t.Fatalf("write: %v", err)
	}
	r2 := make([]byte, 16)
	n2, err := ic.Read(r2)
	if err != nil || n2 != 4 {
		t.Fatalf("second read: n=%d err=%v", n2, err)
	}
	_ = ic.Close()
	<-done

	br, bw, firstHex, lastHex := ic.Snapshot()
	if br != 20 || bw != 5 {
		t.Fatalf("expected bytesRead=20 bytesWritten=5, got %d / %d", br, bw)
	}
	if firstHex != "160301000b6162636465666768696a6b" {
		t.Fatalf("unexpected firstHex: %q", firstHex)
	}
	if lastHex != "deadbeef" {
		t.Fatalf("unexpected lastHex: %q", lastHex)
	}

	// Verify MITM CONNECT path records InspectConn byte counts + ClientFirstHex (TLS ClientHello 0x1603...).
	tmpDir := t.TempDir()
	cm, err := cert.NewCertificateManager(
		filepath.Join(tmpDir, "ca.crt"),
		filepath.Join(tmpDir, "ca.key"),
	)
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

	conn, err := net.DialTimeout("tcp", ps.listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("CONNECT diag.cealer.local:443 HTTP/1.1\r\nHost: diag.cealer.local:443\r\n\r\n"))
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT diag failed: resp=%v err=%v", resp, err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(cm.RootCert)
	tc := tls.Client(conn, &tls.Config{
		ServerName: "diag.cealer.local",
		RootCAs:    roots,
		NextProtos: []string{"h2", "http/1.1"},
	})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("tls handshake with RootCA pool failed: %v", err)
	}
	_, _ = tc.Write([]byte("GET /ping HTTP/1.1\r\nHost: diag.cealer.local\r\nConnection: close\r\n\r\n"))
	_, _ = http.ReadResponse(bufio.NewReader(tc), nil)
	_ = tc.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, ring := SnapshotRawConnectRing(25)
		for i := len(ring) - 1; i >= 0; i-- {
			ev := ring[i]
			if ev.HostPort == "diag.cealer.local:443" && ev.ClientBytesRead > 0 && ev.ClientBytesWritten > 0 && strings.HasPrefix(ev.ClientFirstHex, "1603") {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, ring := SnapshotRawConnectRing(10)
	t.Fatalf("expected InspectConn telemetry on diag.cealer.local:443 in raw_connect_ring, got %+v", ring)
}

func TestV160_SanitizeMITMResponseStripsHSTSAndHPKP(t *testing.T) {
	before := SnapshotHeaderAudit().HSTSStrippedCount

	resp := &http.Response{
		StatusCode: 200,
		Header:     make(http.Header),
	}
	resp.Header.Set("Alt-Svc", `h3=":443"; ma=86400`)
	resp.Header.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
	resp.Header.Set("Public-Key-Pins", `pin-sha256="abc="; max-age=2592000`)
	resp.Header.Add("Set-Cookie", "SID=one; Path=/; HttpOnly")
	resp.Header.Add("Set-Cookie", "HSID=two; Path=/; Secure")

	altSvcRemoved, setCookieCount := sanitizeMITMResponse(resp)
	if !altSvcRemoved {
		t.Fatalf("expected altSvcRemoved=true")
	}
	if setCookieCount != 2 {
		t.Fatalf("expected setCookieCount=2, got %d", setCookieCount)
	}
	if resp.Header.Get("Alt-Svc") != "" {
		t.Fatalf("Alt-Svc was not stripped: %q", resp.Header.Get("Alt-Svc"))
	}
	if resp.Header.Get("Strict-Transport-Security") != "" {
		t.Fatalf("Strict-Transport-Security was not stripped: %q", resp.Header.Get("Strict-Transport-Security"))
	}
	if resp.Header.Get("Public-Key-Pins") != "" {
		t.Fatalf("Public-Key-Pins was not stripped: %q", resp.Header.Get("Public-Key-Pins"))
	}
	if got := resp.Header.Values("Set-Cookie"); len(got) != 2 {
		t.Fatalf("expected 2 preserved Set-Cookie headers, got %v", got)
	}

	after := SnapshotHeaderAudit().HSTSStrippedCount
	if after <= before {
		t.Fatalf("expected HSTSStrippedCount to increment from %d, got %d", before, after)
	}
}
