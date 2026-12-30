package proxy

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	maxTranslateCacheEntries = 4096
	translateBatchMaxChars   = 1800
	translateBatchMaxItems   = 25
	translateBatchDelimiter  = "[99001]"
)

var translateDelimiterRE = regexp.MustCompile(`\s*\[\s*99001\s*\]\s*`)

// TranslateRequest is the JSON input passed from WKWebView / Swift to Go.
type TranslateRequest struct {
	Texts      []string `json:"texts"`
	TargetLang string   `json:"target_lang"`
	SourceLang string   `json:"source_lang,omitempty"`
}

// TranslateResponse is the JSON result returned to Swift / WKWebView.
type TranslateResponse struct {
	OK           bool     `json:"ok"`
	Translations []string `json:"translations,omitempty"`
	DetectedLang string   `json:"detected_lang,omitempty"`
	GFEIP        string   `json:"gfe_ip,omitempty"`
	CacheHits    int      `json:"cache_hits,omitempty"`
	Error        string   `json:"error,omitempty"`
}

var (
	translateCacheMu sync.RWMutex
	translateCache   = make(map[string]string, 512)

	// Test seam: when non-empty, TranslateTexts hits this HTTP URL directly
	// instead of dialing GFE over TLS.
	translateEndpointOverride string
)

func normalizeTargetLang(lang string) string {
	l := strings.TrimSpace(lang)
	if l == "" {
		return "zh-CN"
	}
	return l
}

func translateCacheKey(targetLang, src string) string {
	return targetLang + "\x00" + src
}

func lookupTranslateCache(targetLang, src string) (string, bool) {
	key := translateCacheKey(targetLang, src)
	translateCacheMu.RLock()
	val, ok := translateCache[key]
	translateCacheMu.RUnlock()
	return val, ok
}

func storeTranslateCache(targetLang, src, dst string) {
	if src == "" || dst == "" || len(src) > 512 {
		return
	}
	key := translateCacheKey(targetLang, src)
	translateCacheMu.Lock()
	if len(translateCache) >= maxTranslateCacheEntries {
		// Evict roughly half to stay bounded without extra allocations.
		evict := maxTranslateCacheEntries / 2
		for k := range translateCache {
			delete(translateCache, k)
			evict--
			if evict <= 0 {
				break
			}
		}
	}
	translateCache[key] = dst
	translateCacheMu.Unlock()
}

// TranslateTexts translates texts into targetLang via Sticky GFE (SNI=g.cn,
// HTTP/1.1 only), using an in-memory cache and batch splitting with automatic
// per-item fallback if delimiter count mismatches.
func TranslateTexts(ctx context.Context, texts []string, targetLang string) TranslateResponse {
	targetLang = normalizeTargetLang(targetLang)
	if len(texts) == 0 {
		return TranslateResponse{OK: true, Translations: []string{}}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	out := make([]string, len(texts))
	type missItem struct {
		idx int
		raw string
	}
	var misses []missItem
	cacheHits := 0

	for i, t := range texts {
		trimmed := strings.TrimSpace(t)
		if trimmed == "" {
			out[i] = t
			continue
		}
		if cached, ok := lookupTranslateCache(targetLang, t); ok {
			out[i] = cached
			cacheHits++
			continue
		}
		misses = append(misses, missItem{idx: i, raw: t})
	}

	if len(misses) == 0 {
		return TranslateResponse{
			OK:           true,
			Translations: out,
			GFEIP:        GetStickyGFEIP(gfeIPPool),
			CacheHits:    cacheHits,
		}
	}

	var (
		detectedLang string
		usedIP       string
	)

	// Partition uncached items into bounded batches.
	for start := 0; start < len(misses); {
		end := start
		chars := 0
		for end < len(misses) && (end-start) < translateBatchMaxItems {
			nextLen := len(misses[end].raw) + len(translateBatchDelimiter) + 2
			if end > start && chars+nextLen > translateBatchMaxChars {
				break
			}
			chars += nextLen
			end++
		}

		chunk := misses[start:end]
		inputs := make([]string, len(chunk))
		for k, item := range chunk {
			inputs[k] = item.raw
		}

		translated, det, ip, err := translateChunk(ctx, inputs, targetLang)
		if err != nil {
			return TranslateResponse{
				OK:        false,
				GFEIP:     ip,
				CacheHits: cacheHits,
				Error:     err.Error(),
			}
		}
		if detectedLang == "" && det != "" {
			detectedLang = det
		}
		if ip != "" {
			usedIP = ip
		}
		for k, item := range chunk {
			val := item.raw
			if k < len(translated) && translated[k] != "" {
				val = translated[k]
				storeTranslateCache(targetLang, item.raw, val)
			}
			out[item.idx] = val
		}
		start = end
	}

	return TranslateResponse{
		OK:           true,
		Translations: out,
		DetectedLang: detectedLang,
		GFEIP:        usedIP,
		CacheHits:    cacheHits,
	}
}

func translateChunk(ctx context.Context, inputs []string, targetLang string) ([]string, string, string, error) {
	if len(inputs) == 1 {
		res, det, ip, err := callGFETranslateAPI(ctx, inputs[0], targetLang)
		if err != nil {
			return nil, det, ip, err
		}
		return []string{res}, det, ip, nil
	}

	sanitized := make([]string, len(inputs))
	for i, s := range inputs {
		sanitized[i] = strings.Join(strings.Fields(s), " ")
	}
	joined := strings.Join(sanitized, "\n"+translateBatchDelimiter+"\n")
	res, det, ip, err := callGFETranslateAPI(ctx, joined, targetLang)
	if err != nil {
		return nil, det, ip, err
	}

	parts := splitTranslatedBatch(res)
	if len(parts) == len(inputs) {
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
			if parts[i] == "" {
				parts[i] = inputs[i]
			}
		}
		return parts, det, ip, nil
	}

	// Fallback: translate individually (bounded concurrency 4) if a batch had
	// unexpected delimiter merging/dropping so DOM nodes never misalign.
	out := make([]string, len(inputs))
	var (
		mu       sync.Mutex
		firstErr error
	)
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, s := range inputs {
		wg.Add(1)
		go func(idx int, text string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			single, sdet, sip, serr := callGFETranslateAPI(ctx, text, targetLang)
			mu.Lock()
			if serr != nil && firstErr == nil {
				firstErr = serr
			} else if serr == nil {
				out[idx] = single
				if det == "" && sdet != "" {
					det = sdet
				}
				if sip != "" {
					ip = sip
				}
			}
			mu.Unlock()
		}(i, s)
	}
	wg.Wait()
	if firstErr != nil {
		return nil, det, ip, firstErr
	}
	return out, det, ip, nil
}

func splitTranslatedBatch(joined string) []string {
	return translateDelimiterRE.Split(joined, -1)
}

func callGFETranslateAPI(ctx context.Context, query, targetLang string) (translated, detectedLang, gfeIP string, err error) {
	if translateEndpointOverride != "" {
		res, det, perr := postTranslateHTTP(ctx, http.DefaultClient, translateEndpointOverride, query, targetLang, "")
		return res, det, "override", perr
	}

	maxAttempts := 3
	if len(gfeIPPool) < maxAttempts {
		maxAttempts = len(gfeIPPool)
	}
	if maxAttempts < 1 {
		maxAttempts = 1
	}

	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		ip := GetStickyGFEIP(gfeIPPool)
		if ip == "" && len(gfeIPPool) > 0 {
			ip = gfeIPPool[attempt%len(gfeIPPool)]
		}
		client := newGFETranslateHTTPClient(ip)
		res, det, err := postTranslateHTTP(
			ctx,
			client,
			"https://translate.googleapis.com/translate_a/single?client=gtx&sl=auto&tl="+url.QueryEscape(targetLang)+"&dt=t",
			query,
			targetLang,
			ip,
		)
		if err == nil {
			return res, det, ip, nil
		}
		lastErr = err
		RotateStickyGFEIP(gfeIPPool, ip)
	}
	return "", "", GetStickyGFEIP(gfeIPPool), lastErr
}

func newGFETranslateHTTPClient(ip string) *http.Client {
	dialer := &net.Dialer{Timeout: 6 * time.Second}
	tr := &http.Transport{
		ForceAttemptHTTP2: false,
		TLSNextProto:      make(map[string]func(string, *tls.Conn) http.RoundTripper),
		DisableKeepAlives: true,
		DialTLSContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			conn, err := dialer.DialContext(dctx, "tcp", net.JoinHostPort(ip, "443"))
			if err != nil {
				return nil, err
			}
			tlsConn := tls.Client(conn, &tls.Config{
				ServerName:         "g.cn",
				InsecureSkipVerify: true,
				NextProtos:         []string{"http/1.1"},
			})
			if err := tlsConn.HandshakeContext(dctx); err != nil {
				_ = conn.Close()
				return nil, err
			}
			if !verifyGFECert(tlsConn) {
				_ = tlsConn.Close()
				return nil, fmt.Errorf("GFE cert verification failed for %s", ip)
			}
			return tlsConn, nil
		},
	}
	return &http.Client{
		Transport: tr,
		Timeout:   10 * time.Second,
	}
}

func verifyGFECert(tc *tls.Conn) bool {
	state := tc.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return false
	}
	leaf := state.PeerCertificates[0]
	for _, host := range []string{"g.cn", "translate.googleapis.com", "*.google.cn"} {
		if leaf.VerifyHostname(host) == nil {
			return true
		}
	}
	return false
}

func postTranslateHTTP(
	ctx context.Context,
	client *http.Client,
	endpointURL, query, targetLang, gfeIP string,
) (string, string, error) {
	form := url.Values{}
	form.Set("q", query)
	if strings.Contains(endpointURL, "?") {
		// Query params already embedded.
	} else {
		endpointURL += "?client=gtx&sl=auto&tl=" + url.QueryEscape(targetLang) + "&dt=t"
	}

	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpointURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15")

	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("translate HTTP %d (%s)", resp.StatusCode, truncateDiag(string(body), 120))
	}
	return parseGoogleTranslateGTXResponse(body)
}

func parseGoogleTranslateGTXResponse(body []byte) (string, string, error) {
	var raw []any
	if err := json.Unmarshal(body, &raw); err != nil {
		return "", "", fmt.Errorf("decode translate response: %w", err)
	}
	if len(raw) == 0 {
		return "", "", fmt.Errorf("empty translate response")
	}

	var sb strings.Builder
	if segments, ok := raw[0].([]any); ok {
		for _, segAny := range segments {
			seg, ok := segAny.([]any)
			if !ok || len(seg) == 0 {
				continue
			}
			if piece, ok := seg[0].(string); ok {
				sb.WriteString(piece)
			}
		}
	}

	detected := ""
	if len(raw) >= 3 {
		if s, ok := raw[2].(string); ok {
			detected = s
		}
	}
	return sb.String(), detected, nil
}
