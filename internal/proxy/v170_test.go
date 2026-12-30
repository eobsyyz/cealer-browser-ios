package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/xihale/snirect/internal/rules"
)

func TestV170_XVAndMediaCDNRulesAndFallbackPools(t *testing.T) {
	r, err := rules.LoadRules()
	if err != nil {
		t.Fatalf("LoadRules: %v", err)
	}

	for _, host := range []string{
		"www.xvideos.com",
		"www.xvideos.red",
		"cdn77-vid.xvideos-cdn.com",
		"cdn77-vid-mp4.xvideos-cdn.com",
		"hls.xv-cdn.com",
		"vid.xnxx-cdn.com",
	} {
		sni, ok := r.GetAlterHostname(host)
		if !ok || sni != "" {
			t.Fatalf("GetAlterHostname(%q) = (%q, %v), want (\"\", true)", host, sni, ok)
		}
		cv, ok := r.GetCertVerify(host)
		if !ok || cv.Enabled {
			t.Fatalf("GetCertVerify(%q) = (%+v, %v), want disabled", host, cv, ok)
		}
	}

	if got := classifyRuleGroup("cdn77-vid.xvideos-cdn.com"); got != "XV_MEDIA_CDN" {
		t.Fatalf("classifyRuleGroup(cdn77-vid.xvideos-cdn.com) = %q, want XV_MEDIA_CDN", got)
	}
	if got := classifyRuleGroup("www.xvideos.com"); got != "XV_WEB" {
		t.Fatalf("classifyRuleGroup(www.xvideos.com) = %q, want XV_WEB", got)
	}

	if !isMediaCDNHost("cdn77-vid.xvideos-cdn.com") || !isMediaCDNHost("r1---sn-4g5e6nez.googlevideo.com") || !isMediaCDNHost("video.twimg.com") {
		t.Fatalf("expected media CDN hosts to be flagged as high-throughput")
	}
	if isMediaCDNHost("github.com") {
		t.Fatalf("github.com should not be flagged as media CDN")
	}

	cdnPool := FallbackIPsForHost("cdn77-vid.xvideos-cdn.com", "")
	if len(cdnPool) < 4 {
		t.Fatalf("expected multi-IP pool for XV media CDN, got %v", cdnPool)
	}
	webPool := FallbackIPsForHost("www.xvideos.com", "")
	if len(webPool) < 4 {
		t.Fatalf("expected multi-IP pool for XV web, got %v", webPool)
	}
}

func TestV170_WriteHTTPResponsePreserveMulti_LargeBodyChunkedAndHead(t *testing.T) {
	// 1) Large 384KB response body with multi Set-Cookie & Alt-Svc/HSTS stripping
	payload := bytes.Repeat([]byte("0123456789abcdef"), 24*1024) // 384 KB
	resp := &http.Response{
		Status:        "206 Partial Content",
		StatusCode:    http.StatusPartialContent,
		Header:        make(http.Header),
		ContentLength: int64(len(payload)),
		Body:          io.NopCloser(bytes.NewReader(payload)),
	}
	resp.Header.Add("Set-Cookie", "a=1; Path=/")
	resp.Header.Add("Set-Cookie", "b=2; Path=/")
	resp.Header.Add("Alt-Svc", `h3=":443"`)
	resp.Header.Add("Strict-Transport-Security", "max-age=31536000")
	resp.Header.Add("Public-Key-Pins", `pin-sha256="x"`)

	var out bytes.Buffer
	if err := writeHTTPResponsePreserveMulti(&out, resp); err != nil {
		t.Fatalf("writeHTTPResponsePreserveMulti(384KB): %v", err)
	}

	parsed, err := http.ReadResponse(bufio.NewReader(&out), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("ReadResponse(384KB): %v", err)
	}
	gotBody, err := io.ReadAll(parsed.Body)
	_ = parsed.Body.Close()
	if err != nil {
		t.Fatalf("ReadAll(384KB): %v", err)
	}
	if !bytes.Equal(gotBody, payload) {
		t.Fatalf("body mismatch: got %d bytes, want %d bytes", len(gotBody), len(payload))
	}
	if cookies := parsed.Header.Values("Set-Cookie"); len(cookies) != 2 {
		t.Fatalf("expected 2 preserved Set-Cookie headers, got %v", cookies)
	}
	if parsed.Header.Get("Alt-Svc") != "" || parsed.Header.Get("Strict-Transport-Security") != "" || parsed.Header.Get("Public-Key-Pins") != "" {
		t.Fatalf("security/alt-svc headers not stripped: %+v", parsed.Header)
	}

	// 2) Chunked transfer encoding
	chunkBody := bytes.Repeat([]byte("chunk-data-"), 4096)
	chunkResp := &http.Response{
		Status:           "200 OK",
		StatusCode:       http.StatusOK,
		Header:           make(http.Header),
		ContentLength:    -1,
		TransferEncoding: []string{"chunked"},
		Body:             io.NopCloser(bytes.NewReader(chunkBody)),
	}
	var chunkOut bytes.Buffer
	if err := writeHTTPResponsePreserveMulti(&chunkOut, chunkResp); err != nil {
		t.Fatalf("writeHTTPResponsePreserveMulti(chunked): %v", err)
	}
	parsedChunk, err := http.ReadResponse(bufio.NewReader(&chunkOut), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("ReadResponse(chunked): %v", err)
	}
	gotChunk, err := io.ReadAll(parsedChunk.Body)
	_ = parsedChunk.Body.Close()
	if err != nil || !bytes.Equal(gotChunk, chunkBody) {
		t.Fatalf("chunked body mismatch: err=%v len=%d want=%d", err, len(gotChunk), len(chunkBody))
	}

	// 3) HEAD response (no body)
	headResp := &http.Response{
		Status:        "200 OK",
		StatusCode:    http.StatusOK,
		Header:        make(http.Header),
		ContentLength: 1024,
		Request:       &http.Request{Method: http.MethodHead},
		Body:          io.NopCloser(strings.NewReader("")),
	}
	var headOut bytes.Buffer
	if err := writeHTTPResponsePreserveMulti(&headOut, headResp); err != nil {
		t.Fatalf("writeHTTPResponsePreserveMulti(HEAD): %v", err)
	}
	parsedHead, err := http.ReadResponse(bufio.NewReader(&headOut), &http.Request{Method: http.MethodHead})
	if err != nil {
		t.Fatalf("ReadResponse(HEAD): %v", err)
	}
	_ = parsedHead.Body.Close()
}

func TestV170_TranslateTexts_BatchCacheAndFallback(t *testing.T) {
	translateCacheMu.Lock()
	clear(translateCache)
	translateCacheMu.Unlock()

	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_ = r.ParseForm()
		q := r.FormValue("q")
		var outText string
		if strings.Contains(q, translateBatchDelimiter) {
			if strings.Contains(q, "force-fallback") {
				// Simulate dropped delimiter to trigger per-item fallback.
				outText = "missing-delimiter"
			} else {
				parts := strings.Split(q, "\n"+translateBatchDelimiter+"\n")
				mapped := make([]string, len(parts))
				for i, p := range parts {
					mapped[i] = "译:" + p
				}
				outText = strings.Join(mapped, "\n"+translateBatchDelimiter+"\n")
			}
		} else {
			outText = "单:" + q
		}
		payload := []any{
			[]any{[]any{outText, q}},
			nil,
			"en",
		}
		_ = json.NewEncoder(w).Encode(payload)
	}))
	defer srv.Close()

	prevOverride := translateEndpointOverride
	translateEndpointOverride = srv.URL
	defer func() { translateEndpointOverride = prevOverride }()

	// 1) Batch translation
	res := TranslateTexts(context.Background(), []string{"Hello", "Watch video"}, "zh-CN")
	if !res.OK || len(res.Translations) != 2 {
		t.Fatalf("expected OK with 2 translations, got %+v", res)
	}
	if res.Translations[0] != "译:Hello" || res.Translations[1] != "译:Watch video" {
		t.Fatalf("unexpected batch translations: %v", res.Translations)
	}
	if res.DetectedLang != "en" {
		t.Fatalf("expected detectedLang=en, got %q", res.DetectedLang)
	}
	reqsAfterFirst := requests.Load()

	// 2) Second identical call must hit cache (0 new HTTP requests)
	resCached := TranslateTexts(context.Background(), []string{"Hello", "Watch video"}, "zh-CN")
	if !resCached.OK || resCached.CacheHits != 2 || requests.Load() != reqsAfterFirst {
		t.Fatalf("expected 2 cache hits and no HTTP call, got %+v (reqs=%d vs %d)", resCached, requests.Load(), reqsAfterFirst)
	}

	// 3) Delimiter mismatch fallback translates items individually
	resFallback := TranslateTexts(context.Background(), []string{"force-fallback", "Second item"}, "zh-CN")
	if !resFallback.OK || len(resFallback.Translations) != 2 {
		t.Fatalf("expected fallback OK, got %+v", resFallback)
	}
	if resFallback.Translations[0] != "单:force-fallback" || resFallback.Translations[1] != "单:Second item" {
		t.Fatalf("unexpected fallback translations: %v", resFallback.Translations)
	}
}
