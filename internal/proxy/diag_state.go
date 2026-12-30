package proxy

import (
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	diagVirtualHost        = "diag.cealer.local"
	maxFailedHostEvents    = 256
	failedHostWindow       = 60 * time.Second
	maxGoogleLoginTraceLen = 20
)

// FailedHostRecord tracks a recent unmatched (DIRECT) or failed host within 60s.
type FailedHostRecord struct {
	Host   string `json:"host"`
	Kind   string `json:"kind"` // "direct" or "failed"
	Count  int    `json:"count"`
	LastAt string `json:"last_at"`
	Err    string `json:"err,omitempty"`
}

type failedHostEvent struct {
	ts   time.Time
	host string
	kind string
	err  string
}

// GoogleLoginTraceEntry records a Google/Gemini authentication hop.
type GoogleLoginTraceEntry struct {
	TS             string `json:"ts"`
	Host           string `json:"host"`
	Path           string `json:"path"`
	Status         int    `json:"status"`
	Location       string `json:"location,omitempty"`
	SetCookieCount int    `json:"set_cookie_count"`
	GFEIP          string `json:"gfe_ip,omitempty"`
	Err            string `json:"err,omitempty"`
}

// HeaderCookieAudit summarizes Set-Cookie multi-value preservation and Alt-Svc / HSTS stripping.
type HeaderCookieAudit struct {
	AltSvcStrippedCount       uint64 `json:"alt_svc_stripped_count"`
	HSTSStrippedCount         uint64 `json:"hsts_stripped_count"`
	ResponsesWithSetCookie    uint64 `json:"responses_with_set_cookie"`
	MultiSetCookieResponses   uint64 `json:"multi_set_cookie_responses"`
	DiagCookiesProbeHeaderCnt int    `json:"diag_cookies_probe_header_count"`
	DiagCookiesProbeOK        bool   `json:"diag_cookies_probe_ok"`
	DiagCookiesProbeNote      string `json:"diag_cookies_probe_note,omitempty"`
}

// LocalMITMLeafInfo captures the leaf cert properties served for diag.cealer.local.
type LocalMITMLeafInfo struct {
	LeafValidDays  int    `json:"leaf_valid_days"`
	HasSAN         bool   `json:"has_san"`
	HasEKU         bool   `json:"has_eku"`
	ChainLen       int    `json:"chain_len"`
	NegotiatedALPN string `json:"negotiated_alpn"`
	LastProbeAt    string `json:"last_probe_at,omitempty"`
}

// ConnectTraceEntry records every CONNECT request received by the local proxy.
type ConnectTraceEntry struct {
	TS     string `json:"ts"`
	Host   string `json:"host"`
	Port   string `json:"port"`
	Mode   string `json:"mode"` // connect | mitm | diag | direct | client_tls_err | upstream_err | ok
	Detail string `json:"detail,omitempty"`
}

// RawConnectEvent records every CONNECT from the very first line of entry
// regardless of whether it matched a rule, took MITM, or took TUNNEL_DIRECT.
type RawConnectEvent struct {
	id                 uint64
	Timestamp          string `json:"ts"`
	HostPort           string `json:"host_port"`
	MatchedRule        string `json:"matched_rule"` // rule group name or "NONE"
	Mode               string `json:"mode"`         // "MITM" | "TUNNEL_DIRECT" | "LOCAL_DIAG"
	TargetIP           string `json:"target_ip"`
	UpstreamSNI        string `json:"upstream_sni"`
	ClientBytesRead    int64  `json:"client_bytes_read"`
	ClientBytesWritten int64  `json:"client_bytes_written"`
	ClientFirstHex     string `json:"client_first_hex,omitempty"`
	ClientLastHex      string `json:"client_last_hex,omitempty"`
	ClientTLSErr       string `json:"client_tls_err"`
	UpstreamErr        string `json:"upstream_err"`
	HTTPStatus         int    `json:"http_status"`
}

const (
	maxConnectTraceLen = 30
	maxRawConnectRing  = 50
)

var (
	diagMu             sync.Mutex
	failedEvents       []failedHostEvent
	googleLoginTrace   []GoogleLoginTraceEntry
	connectTrace       []ConnectTraceEntry
	rawConnectRing     []RawConnectEvent
	rawConnectSeq      uint64
	lastLocalMITMProbe LocalMITMLeafInfo

	totalAcceptedConns      atomic.Int64
	totalConnectRequests    atomic.Uint64
	altSvcStrippedCount     atomic.Uint64
	hstsStrippedCount       atomic.Uint64
	responsesWithSetCookie  atomic.Uint64
	multiSetCookieResponses atomic.Uint64

	directSplitFallbackEnabled atomic.Bool

	// Sticky GFE IP state: pin one lowest-latency working GFE IP per session,
	// rotating ONLY on dial/handshake failure or 302 -> /sorry/index.
	stickyGFEMu     sync.Mutex
	stickyGFEIP     string
	stickyGFEIndex  int
	stickyGFELatMap = make(map[string]time.Duration)
)

func init() {
	directSplitFallbackEnabled.Store(true)
}

// SetDirectSplitFallback controls whether unmatched port-443 DIRECT tunnels
// retry with TCP-level TLSRecordSplitConn on early reset/timeout.
func SetDirectSplitFallback(enabled bool) {
	directSplitFallbackEnabled.Store(enabled)
}

// DirectSplitFallbackEnabled reports whether unmatched DIRECT TLS split retry is enabled.
func DirectSplitFallbackEnabled() bool {
	return directSplitFallbackEnabled.Load()
}

// IncAcceptedConns increments the Accept()-layer connection counter.
func IncAcceptedConns() {
	totalAcceptedConns.Add(1)
}

// TotalAcceptedConns returns the total number of TCP connections accepted by the proxy listener.
func TotalAcceptedConns() int64 {
	return totalAcceptedConns.Load()
}

// AppendRawConnect creates a RawConnectEvent at CONNECT entry and returns a
// thread-safe update callback so the handler fills outcome fields on finish.
func AppendRawConnect(hostPort string) func(func(*RawConnectEvent)) {
	diagMu.Lock()
	rawConnectSeq++
	id := rawConnectSeq
	ev := RawConnectEvent{
		id:          id,
		Timestamp:   time.Now().Format("15:04:05"),
		HostPort:    hostPort,
		MatchedRule: "NONE",
		Mode:        "TUNNEL_DIRECT",
	}
	rawConnectRing = append(rawConnectRing, ev)
	if len(rawConnectRing) > maxRawConnectRing {
		rawConnectRing = append([]RawConnectEvent(nil), rawConnectRing[len(rawConnectRing)-maxRawConnectRing:]...)
	}
	diagMu.Unlock()
	return func(fn func(*RawConnectEvent)) {
		if fn == nil {
			return
		}
		diagMu.Lock()
		for i := len(rawConnectRing) - 1; i >= 0; i-- {
			if rawConnectRing[i].id == id {
				fn(&rawConnectRing[i])
				break
			}
		}
		diagMu.Unlock()
	}
}

// SnapshotRawConnectRing returns total accepted conns and the last limit raw CONNECT events.
func SnapshotRawConnectRing(limit int) (int64, []RawConnectEvent) {
	diagMu.Lock()
	src := rawConnectRing
	if limit > 0 && len(src) > limit {
		src = src[len(src)-limit:]
	}
	out := make([]RawConnectEvent, len(src))
	copy(out, src)
	diagMu.Unlock()
	return totalAcceptedConns.Load(), out
}

// RecordConnectTrace appends a CONNECT lifecycle event to the diagnostic buffer.
func RecordConnectTrace(host, port, mode, detail string) {
	if mode == "connect" {
		totalConnectRequests.Add(1)
	}
	entry := ConnectTraceEntry{
		TS:     time.Now().Format("15:04:05"),
		Host:   normalizeFallbackHost(host),
		Port:   port,
		Mode:   mode,
		Detail: truncateDiag(detail, 120),
	}
	diagMu.Lock()
	connectTrace = append(connectTrace, entry)
	if len(connectTrace) > maxConnectTraceLen {
		connectTrace = append([]ConnectTraceEntry(nil), connectTrace[len(connectTrace)-maxConnectTraceLen:]...)
	}
	diagMu.Unlock()
}

// SnapshotConnectTrace returns total CONNECT count and last 30 trace entries.
func SnapshotConnectTrace() (uint64, []ConnectTraceEntry) {
	diagMu.Lock()
	out := make([]ConnectTraceEntry, len(connectTrace))
	copy(out, connectTrace)
	diagMu.Unlock()
	return totalConnectRequests.Load(), out
}

// RecordUnmatchedOrFailedHost records a host that took DIRECT (unmatched) or failed upstream.
func RecordUnmatchedOrFailedHost(host, kind, errText string) {
	h := normalizeFallbackHost(host)
	if h == "" || h == diagVirtualHost {
		return
	}
	now := time.Now()
	diagMu.Lock()
	failedEvents = append(failedEvents, failedHostEvent{
		ts:   now,
		host: h,
		kind: kind,
		err:  truncateDiag(errText, 140),
	})
	if len(failedEvents) > maxFailedHostEvents {
		failedEvents = append([]failedHostEvent(nil), failedEvents[len(failedEvents)-maxFailedHostEvents:]...)
	}
	diagMu.Unlock()
}

// SnapshotUnmatchedOrFailedHosts returns the top 10 hosts in the last 60s.
func SnapshotUnmatchedOrFailedHosts() []FailedHostRecord {
	cutoff := time.Now().Add(-failedHostWindow)
	type aggKey struct {
		host string
		kind string
	}
	agg := make(map[aggKey]*FailedHostRecord)
	latest := make(map[aggKey]time.Time)

	diagMu.Lock()
	kept := failedEvents[:0]
	for _, ev := range failedEvents {
		if ev.ts.Before(cutoff) {
			continue
		}
		kept = append(kept, ev)
		k := aggKey{host: ev.host, kind: ev.kind}
		rec, ok := agg[k]
		if !ok {
			rec = &FailedHostRecord{Host: ev.host, Kind: ev.kind}
			agg[k] = rec
		}
		rec.Count++
		if ev.ts.After(latest[k]) {
			latest[k] = ev.ts
			rec.LastAt = ev.ts.Format("15:04:05")
			if ev.err != "" {
				rec.Err = ev.err
			}
		}
	}
	failedEvents = kept
	diagMu.Unlock()

	out := make([]FailedHostRecord, 0, len(agg))
	for _, rec := range agg {
		out = append(out, *rec)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].LastAt > out[j].LastAt
	})
	if len(out) > 10 {
		out = out[:10]
	}
	return out
}

func isGoogleLoginTraceTarget(host, path string) bool {
	h := normalizeFallbackHost(host)
	p := strings.ToLower(path)
	switch {
	case h == "accounts.google.com" || h == "accounts.youtube.com" || h == "gemini.google.com":
		return true
	case h == "myaccount.google.com" || h == "gds.google.com" || h == "ogs.google.com":
		return true
	case strings.HasSuffix(h, ".clients6.google.com") || h == "oauth2.googleapis.com":
		return true
	case strings.Contains(p, "/sorry/index") || strings.Contains(p, "/httpservice/retry/enablejs") || strings.Contains(p, "setsid") || strings.HasPrefix(p, "/url?"):
		return true
	default:
		return false
	}
}

// RecordGoogleLoginTrace appends a Google/Gemini auth or redirect event.
func RecordGoogleLoginTrace(host, path string, status int, location string, setCookieCount int, gfeIP, errText string) {
	if !isGoogleLoginTraceTarget(host, path) {
		return
	}
	entry := GoogleLoginTraceEntry{
		TS:             time.Now().Format("15:04:05"),
		Host:           normalizeFallbackHost(host),
		Path:           truncateDiag(path, 96),
		Status:         status,
		Location:       truncateDiag(location, 140),
		SetCookieCount: setCookieCount,
		GFEIP:          gfeIP,
		Err:            truncateDiag(errText, 120),
	}
	diagMu.Lock()
	googleLoginTrace = append(googleLoginTrace, entry)
	if len(googleLoginTrace) > maxGoogleLoginTraceLen {
		googleLoginTrace = append([]GoogleLoginTraceEntry(nil), googleLoginTrace[len(googleLoginTrace)-maxGoogleLoginTraceLen:]...)
	}
	diagMu.Unlock()
}

// SnapshotGoogleLoginTrace returns up to the last 20 Google login trace entries.
func SnapshotGoogleLoginTrace() []GoogleLoginTraceEntry {
	diagMu.Lock()
	out := make([]GoogleLoginTraceEntry, len(googleLoginTrace))
	copy(out, googleLoginTrace)
	diagMu.Unlock()
	return out
}

// RecordHeaderAudit updates Alt-Svc stripping and Set-Cookie counters.
func RecordHeaderAudit(altSvcRemoved bool, setCookieCount int) {
	RecordHeaderAuditEx(altSvcRemoved, false, setCookieCount)
}

// RecordHeaderAuditEx updates Alt-Svc, HSTS stripping, and Set-Cookie counters.
func RecordHeaderAuditEx(altSvcRemoved, hstsRemoved bool, setCookieCount int) {
	if altSvcRemoved {
		altSvcStrippedCount.Add(1)
	}
	if hstsRemoved {
		hstsStrippedCount.Add(1)
	}
	if setCookieCount > 0 {
		responsesWithSetCookie.Add(1)
		if setCookieCount > 1 {
			multiSetCookieResponses.Add(1)
		}
	}
}

// SnapshotHeaderAudit returns the current header/cookie audit counters.
func SnapshotHeaderAudit() HeaderCookieAudit {
	return HeaderCookieAudit{
		AltSvcStrippedCount:     altSvcStrippedCount.Load(),
		HSTSStrippedCount:       hstsStrippedCount.Load(),
		ResponsesWithSetCookie:  responsesWithSetCookie.Load(),
		MultiSetCookieResponses: multiSetCookieResponses.Load(),
	}
}

// RecordLocalMITMProbe stores the last diag.cealer.local certificate inspection.
func RecordLocalMITMProbe(info LocalMITMLeafInfo) {
	info.LastProbeAt = time.Now().Format("15:04:05")
	diagMu.Lock()
	lastLocalMITMProbe = info
	diagMu.Unlock()
}

// SnapshotLocalMITMProbe returns the last recorded diag.cealer.local probe.
func SnapshotLocalMITMProbe() LocalMITMLeafInfo {
	diagMu.Lock()
	out := lastLocalMITMProbe
	diagMu.Unlock()
	return out
}

// ClearDiagState resets diagnostic telemetry (used in tests and network changes).
func ClearDiagState() {
	diagMu.Lock()
	failedEvents = nil
	googleLoginTrace = nil
	diagMu.Unlock()
}

// GetStickyGFEIP returns the currently pinned GFE IP from pool (defaults to pool[0]).
func GetStickyGFEIP(pool []string) string {
	if len(pool) == 0 {
		return ""
	}
	stickyGFEMu.Lock()
	defer stickyGFEMu.Unlock()
	if stickyGFEIP != "" {
		for _, ip := range pool {
			if ip == stickyGFEIP {
				return stickyGFEIP
			}
		}
	}
	stickyGFEIndex = 0
	stickyGFEIP = pool[0]
	return stickyGFEIP
}

// RecordStickyGFELatency updates the pinned GFE IP when a lower-latency IP is
// measured (or initializes it if none is pinned yet).
func RecordStickyGFELatency(ip string, rtt time.Duration) {
	if ip == "" {
		return
	}
	stickyGFEMu.Lock()
	defer stickyGFEMu.Unlock()
	if prev, ok := stickyGFELatMap[ip]; !ok || rtt < prev {
		stickyGFELatMap[ip] = rtt
	}
	if stickyGFEIP == "" {
		stickyGFEIP = ip
		return
	}
	if curLat, ok := stickyGFELatMap[stickyGFEIP]; !ok || rtt < curLat {
		stickyGFEIP = ip
	}
}

// RotateStickyGFEIP switches the pinned GFE IP to the next IP in pool after a
// connection failure or a 302 -> /sorry/index redirect.
func RotateStickyGFEIP(pool []string, failedIP string) string {
	if len(pool) == 0 {
		return ""
	}
	stickyGFEMu.Lock()
	defer stickyGFEMu.Unlock()
	if len(pool) == 1 {
		stickyGFEIP = pool[0]
		return stickyGFEIP
	}
	curIdx := stickyGFEIndex % len(pool)
	if failedIP != "" {
		for i, ip := range pool {
			if ip == failedIP {
				curIdx = i
				break
			}
		}
	}
	nextIdx := (curIdx + 1) % len(pool)
	stickyGFEIndex = nextIdx
	stickyGFEIP = pool[nextIdx]
	return stickyGFEIP
}

// ResetStickyGFEIP clears the pinned GFE IP (e.g. on network change).
func ResetStickyGFEIP() {
	stickyGFEMu.Lock()
	stickyGFEIP = ""
	stickyGFEIndex = 0
	clear(stickyGFELatMap)
	stickyGFEMu.Unlock()
}

func truncateDiag(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if maxLen <= 0 || len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
