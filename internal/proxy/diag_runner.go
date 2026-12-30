package proxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// TransportMatrixEntry records one probe in github_transport_matrix.
type TransportMatrixEntry struct {
	Host        string `json:"host"`
	Mode        string `json:"mode"` // empty_sni | real_sni_plain | real_sni_record_split
	IP          string `json:"ip"`
	OK          bool   `json:"ok"`
	FailedStage string `json:"failed_stage,omitempty"` // tcp | tls | http
	StatusCode  int    `json:"status_code,omitempty"`
	RTTMS       int64  `json:"rtt_ms"`
	Err         string `json:"err,omitempty"`
}

// GFEEndpointHealth records one probe in gfe_endpoint_health.
type GFEEndpointHealth struct {
	Endpoint   string `json:"endpoint"`
	IP         string `json:"ip"`
	OK         bool   `json:"ok"`
	StatusCode int    `json:"status_code,omitempty"`
	Location   string `json:"location,omitempty"`
	RTTMS      int64  `json:"rtt_ms"`
	Err        string `json:"err,omitempty"`
}

// ProxyIngressStats exposes Accept()-level counter and raw CONNECT ring buffer.
type ProxyIngressStats struct {
	TotalAcceptedConns int64             `json:"total_accepted_conns"`
	RawConnectRing     []RawConnectEvent `json:"raw_connect_ring"`
}

// FullDiagnosticsReport contains all diagnostic sections (v1.5.0).
type FullDiagnosticsReport struct {
	GeneratedAt            string                  `json:"generated_at"`
	AppVersion             string                  `json:"app_version,omitempty"`
	CATrustStatus          string                  `json:"ca_trust_status,omitempty"`
	StickyGFEIP            string                  `json:"sticky_gfe_ip,omitempty"`
	LocalMITMProbe         LocalMITMLeafInfo       `json:"local_mitm_probe"`
	ProxyIngressStats      ProxyIngressStats       `json:"proxy_ingress_stats"`
	TotalConnectRequests   uint64                  `json:"total_connect_requests"`
	ConnectTrace           []ConnectTraceEntry     `json:"connect_trace"`
	GitHubTransportMatrix  []TransportMatrixEntry  `json:"github_transport_matrix"`
	GFEEndpointHealth      []GFEEndpointHealth     `json:"gfe_endpoint_health"`
	UnmatchedOrFailedHosts []FailedHostRecord      `json:"unmatched_or_failed_hosts"`
	HeaderCookieAudit      HeaderCookieAudit       `json:"header_cookie_audit"`
	GoogleLoginTrace       []GoogleLoginTraceEntry `json:"google_login_trace"`
	WKWebViewErrors        []interface{}           `json:"wkwebview_errors"`
}

// WarmStickyGFEIP concurrently probes gfeIPPool for /generate_204 and pins the
// lowest-latency working IP that does not redirect to /sorry/index.
func (s *ProxyServer) WarmStickyGFEIP(ctx context.Context) string {
	type res struct {
		ip  string
		rtt time.Duration
		ok  bool
	}
	pCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	ch := make(chan res, len(gfeIPPool))
	for _, ip := range gfeIPPool {
		go func(ip string) {
			h := probeSingleGFE(pCtx, ip, "www.google.com", "/generate_204")
			ch <- res{ip: ip, rtt: time.Duration(h.RTTMS) * time.Millisecond, ok: h.OK && h.StatusCode == 204}
		}(ip)
	}
	var bestIP string
	var bestRTT time.Duration
	for range gfeIPPool {
		r := <-ch
		if r.ok && (bestIP == "" || r.rtt < bestRTT) {
			bestIP = r.ip
			bestRTT = r.rtt
		}
	}
	if bestIP != "" {
		RecordStickyGFELatency(bestIP, bestRTT)
	}
	return GetStickyGFEIP(gfeIPPool)
}

// serveDiagVirtualHost serves https://diag.cealer.local locally after the client
// MITM TLS handshake completes (never dials upstream).
func (s *ProxyServer) serveDiagVirtualHost(client *tls.Conn) {
	defer client.Close()
	state := client.ConnectionState()
	info := LocalMITMLeafInfo{
		NegotiatedALPN: state.NegotiatedProtocol,
	}
	// Inspect the certificate we presented for diag.cealer.local.
	if s.CA != nil {
		if cert, err := s.CA.GetCertificate(&tls.ClientHelloInfo{ServerName: diagVirtualHost}); err == nil && cert != nil {
			info.ChainLen = len(cert.Certificate)
			if cert.Leaf != nil {
				days := int(time.Until(cert.Leaf.NotAfter).Hours() / 24)
				info.LeafValidDays = days
				info.HasSAN = len(cert.Leaf.DNSNames) > 0
				for _, eku := range cert.Leaf.ExtKeyUsage {
					if eku == 1 { // x509.ExtKeyUsageServerAuth
						info.HasEKU = true
						break
					}
				}
			}
		}
	}
	RecordLocalMITMProbe(info)

	br := s.getGitHubReader(client)
	defer s.putGitHubReader(br)

	for {
		_ = client.SetReadDeadline(time.Now().Add(15 * time.Second))
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		_ = req.Body.Close()

		var body string
		headers := make(http.Header)
		headers.Set("Content-Type", "application/json; charset=utf-8")
		headers.Set("Cache-Control", "no-store")
		headers.Set("Connection", "close")

		switch req.URL.Path {
		case "/cookies":
			headers.Add("Set-Cookie", "cealer_diag_a=1; Path=/; Secure; SameSite=Lax")
			headers.Add("Set-Cookie", "cealer_diag_b=2; Path=/; Secure; SameSite=Lax")
			body = `{"ok":true,"host":"diag.cealer.local","path":"/cookies","set_cookie_count":2}`
		default:
			body = fmt.Sprintf(`{"ok":true,"host":"diag.cealer.local","path":%q,"alpn":%q,"leaf_valid_days":%d,"has_san":%t,"has_eku":%t,"chain_len":%d}`,
				req.URL.Path, info.NegotiatedALPN, info.LeafValidDays, info.HasSAN, info.HasEKU, info.ChainLen)
		}

		headers.Set("Content-Length", fmt.Sprintf("%d", len(body)))
		var sb strings.Builder
		sb.WriteString("HTTP/1.1 200 OK\r\n")
		for k, vals := range headers {
			for _, v := range vals {
				sb.WriteString(k)
				sb.WriteString(": ")
				sb.WriteString(v)
				sb.WriteString("\r\n")
			}
		}
		sb.WriteString("\r\n")
		sb.WriteString(body)
		if _, err := io.WriteString(client, sb.String()); err != nil {
			return
		}
		return
	}
}

// RunFullDiagnostics probes GitHub transport matrix, GFE endpoint health, and
// returns the consolidated diagnostic report snapshot.
func (s *ProxyServer) RunFullDiagnostics(ctx context.Context, caTrustStatus, appVersion string, wkErrors []interface{}) FullDiagnosticsReport {
	if wkErrors == nil {
		wkErrors = []interface{}{}
	}
	totalConns, connTrace := SnapshotConnectTrace()
	acceptedConns, rawRing := SnapshotRawConnectRing(25)
	report := FullDiagnosticsReport{
		GeneratedAt:    time.Now().Format(time.RFC3339),
		AppVersion:     appVersion,
		CATrustStatus:  caTrustStatus,
		StickyGFEIP:    GetStickyGFEIP(gfeIPPool),
		LocalMITMProbe: SnapshotLocalMITMProbe(),
		ProxyIngressStats: ProxyIngressStats{
			TotalAcceptedConns: acceptedConns,
			RawConnectRing:     rawRing,
		},
		TotalConnectRequests:   totalConns,
		ConnectTrace:           connTrace,
		GitHubTransportMatrix:  probeGitHubTransportMatrix(ctx),
		GFEEndpointHealth:      probeGFEEndpointHealth(ctx),
		UnmatchedOrFailedHosts: SnapshotUnmatchedOrFailedHosts(),
		HeaderCookieAudit:      SnapshotHeaderAudit(),
		GoogleLoginTrace:       SnapshotGoogleLoginTrace(),
		WKWebViewErrors:        wkErrors,
	}
	// If local proxy is listening, run a real loopback /cookies audit check.
	if s != nil && s.Config != nil && s.Config.Server.Port > 0 && s.CA != nil {
		audit := probeLocalCookiesThroughProxy(ctx, s)
		report.HeaderCookieAudit.DiagCookiesProbeHeaderCnt = audit.count
		report.HeaderCookieAudit.DiagCookiesProbeOK = audit.ok
		report.HeaderCookieAudit.DiagCookiesProbeNote = audit.note
	}
	return report
}

type cookieProbeResult struct {
	count int
	ok    bool
	note  string
}

func probeLocalCookiesThroughProxy(ctx context.Context, s *ProxyServer) cookieProbeResult {
	pCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	addr := fmt.Sprintf("127.0.0.1:%d", s.Config.Server.Port)
	var d net.Dialer
	raw, err := d.DialContext(pCtx, "tcp", addr)
	if err != nil {
		return cookieProbeResult{note: "connect failed: " + err.Error()}
	}
	defer raw.Close()
	_, err = io.WriteString(raw, "CONNECT diag.cealer.local:443 HTTP/1.1\r\nHost: diag.cealer.local:443\r\n\r\n")
	if err != nil {
		return cookieProbeResult{note: "CONNECT write failed: " + err.Error()}
	}
	buf := make([]byte, 256)
	_ = raw.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := raw.Read(buf)
	if err != nil || !strings.Contains(string(buf[:n]), "200") {
		return cookieProbeResult{note: "CONNECT rejected"}
	}
	tc := tls.Client(raw, &tls.Config{
		ServerName:         diagVirtualHost,
		InsecureSkipVerify: true, // Loopback self-test; cert metadata recorded by serveDiagVirtualHost
		NextProtos:         []string{"http/1.1"},
	})
	if err := tc.HandshakeContext(pCtx); err != nil {
		return cookieProbeResult{note: "TLS failed: " + err.Error()}
	}
	defer tc.Close()
	req, _ := http.NewRequestWithContext(pCtx, http.MethodGet, "https://diag.cealer.local/cookies", nil)
	if err := req.Write(tc); err != nil {
		return cookieProbeResult{note: "request write failed: " + err.Error()}
	}
	br := s.getGitHubReader(tc)
	defer s.putGitHubReader(br)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return cookieProbeResult{note: "response read failed: " + err.Error()}
	}
	_ = resp.Body.Close()
	cnt := len(resp.Header.Values("Set-Cookie"))
	altSvc := resp.Header.Get("Alt-Svc")
	return cookieProbeResult{
		count: cnt,
		ok:    cnt == 2 && altSvc == "",
		note:  fmt.Sprintf("status=%d set_cookie=%d alt_svc_present=%t", resp.StatusCode, cnt, altSvc != ""),
	}
}

func probeGitHubTransportMatrix(ctx context.Context) []TransportMatrixEntry {
	targets := []struct {
		host string
		ip   string
	}{
		{host: "github.com", ip: "20.205.243.166"},
		{host: "github.githubassets.com", ip: "185.199.108.154"},
	}
	modes := []string{"empty_sni", "real_sni_plain", "real_sni_record_split"}
	out := make([]TransportMatrixEntry, 0, len(targets)*len(modes))
	for _, tgt := range targets {
		for _, mode := range modes {
			out = append(out, probeSingleTransport(ctx, tgt.host, tgt.ip, mode))
		}
	}
	return out
}

func probeSingleTransport(ctx context.Context, host, ip, mode string) TransportMatrixEntry {
	res := TransportMatrixEntry{Host: host, Mode: mode, IP: ip}
	start := time.Now()
	pCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	var d net.Dialer
	raw, err := d.DialContext(pCtx, "tcp", net.JoinHostPort(ip, "443"))
	if err != nil {
		res.FailedStage = "tcp"
		res.RTTMS = time.Since(start).Milliseconds()
		res.Err = truncateDiag(err.Error(), 120)
		return res
	}
	defer raw.Close()

	var conn net.Conn = raw
	sni := host
	switch mode {
	case "empty_sni":
		sni = ""
	case "real_sni_record_split":
		conn = NewTLSRecordSplitConn(raw)
	}

	tc := tls.Client(conn, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, // Diagnostic matrix measures transport reachability separately from cert check
		NextProtos:         []string{"http/1.1"},
	})
	if err := tc.HandshakeContext(pCtx); err != nil {
		res.FailedStage = "tls"
		res.RTTMS = time.Since(start).Milliseconds()
		res.Err = truncateDiag(err.Error(), 120)
		return res
	}
	defer tc.Close()

	tr := &http.Transport{
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return tc, nil
		},
		ForceAttemptHTTP2: false,
		TLSNextProto:      make(map[string]func(string, *tls.Conn) http.RoundTripper),
	}
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, _ := http.NewRequestWithContext(pCtx, http.MethodHead, "https://"+host+"/", nil)
	resp, err := client.Do(req)
	res.RTTMS = time.Since(start).Milliseconds()
	if err != nil {
		res.FailedStage = "http"
		res.Err = truncateDiag(err.Error(), 120)
		return res
	}
	_ = resp.Body.Close()
	res.StatusCode = resp.StatusCode
	res.OK = resp.StatusCode > 0
	return res
}

func probeGFEEndpointHealth(ctx context.Context) []GFEEndpointHealth {
	ip := GetStickyGFEIP(gfeIPPool)
	endpoints := []struct {
		host string
		path string
	}{
		{"www.google.com", "/generate_204"},
		{"accounts.google.com", "/ServiceLogin"},
		{"waa-pa.clients6.google.com", "/"},
		{"gemini.google.com", "/"},
		{"accounts.youtube.com", "/"},
	}
	out := make([]GFEEndpointHealth, 0, len(endpoints))
	for _, ep := range endpoints {
		out = append(out, probeSingleGFE(ctx, ip, ep.host, ep.path))
	}
	return out
}

func probeSingleGFE(ctx context.Context, ip, host, path string) GFEEndpointHealth {
	res := GFEEndpointHealth{Endpoint: host + path, IP: ip}
	start := time.Now()
	pCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	var d net.Dialer
	raw, err := d.DialContext(pCtx, "tcp", net.JoinHostPort(ip, "443"))
	if err != nil {
		res.RTTMS = time.Since(start).Milliseconds()
		res.Err = truncateDiag(err.Error(), 120)
		return res
	}
	defer raw.Close()

	tc := tls.Client(raw, &tls.Config{
		ServerName:         "g.cn",
		InsecureSkipVerify: true, // Diagnostic probe against pinned GFE IP
		NextProtos:         []string{"http/1.1"},
	})
	if err := tc.HandshakeContext(pCtx); err != nil {
		res.RTTMS = time.Since(start).Milliseconds()
		res.Err = truncateDiag(err.Error(), 120)
		return res
	}
	defer tc.Close()

	tr := &http.Transport{
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return tc, nil
		},
		ForceAttemptHTTP2: false,
		TLSNextProto:      make(map[string]func(string, *tls.Conn) http.RoundTripper),
	}
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, _ := http.NewRequestWithContext(pCtx, http.MethodHead, "https://"+host+path, nil)
	resp, err := client.Do(req)
	res.RTTMS = time.Since(start).Milliseconds()
	if err != nil {
		res.Err = truncateDiag(err.Error(), 120)
		return res
	}
	_ = resp.Body.Close()
	res.StatusCode = resp.StatusCode
	res.Location = truncateDiag(resp.Header.Get("Location"), 140)
	res.OK = resp.StatusCode > 0 && !strings.Contains(res.Location, "/sorry/index")
	if res.OK {
		RecordStickyGFELatency(ip, time.Duration(res.RTTMS)*time.Millisecond)
	}
	return res
}
