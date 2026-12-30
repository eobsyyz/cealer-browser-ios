package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"time"

	"github.com/xihale/snirect/internal/logger"
)

const mitmCopyBufSize = 256 * 1024

var mitmCopyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, mitmCopyBufSize)
		return &b
	},
}

var mitmStreamReaderPool = sync.Pool{
	New: func() any {
		return bufio.NewReaderSize(nil, mitmCopyBufSize)
	},
}

func getMITMStreamReader(r io.Reader) *bufio.Reader {
	br := mitmStreamReaderPool.Get().(*bufio.Reader)
	br.Reset(r)
	return br
}

func putMITMStreamReader(br *bufio.Reader) {
	if br == nil {
		return
	}
	br.Reset(nil)
	mitmStreamReaderPool.Put(br)
}

// writeMITMBadGateway writes a proper HTTP/1.1 502 Bad Gateway response over an
// already-established local MITM TLS connection so WKWebView surfaces the real
// upstream error instead of NSURLErrorSecureConnectionFailed (-1200).
func writeMITMBadGateway(client net.Conn, host string, err error) {
	errMsg := "upstream connection failed"
	if err != nil {
		errMsg = err.Error()
	}
	body := fmt.Sprintf(
		"<!doctype html><html><head><meta charset=\"utf-8\"><title>502 Bad Gateway</title></head>"+
			"<body style=\"font-family:-apple-system,sans-serif;padding:24px;line-height:1.6\">"+
			"<h2>502 Bad Gateway</h2><p><b>Host:</b> %s</p>"+
			"<pre style=\"background:#f1f3f5;padding:12px;border-radius:8px;white-space:pre-wrap;word-break:break-all\">%s</pre>"+
			"</body></html>",
		html.EscapeString(host),
		html.EscapeString(errMsg),
	)
	resp := fmt.Sprintf(
		"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n%s",
		len(body), body,
	)
	_, _ = io.WriteString(client, resp)
}

// copyHeaderPreserveMulti copies HTTP headers by iterating each slice and
// calling Add so multiple Set-Cookie headers are never collapsed.
func copyHeaderPreserveMulti(dst, src http.Header) {
	for k, vals := range src {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

// sanitizeMITMResponse strips Alt-Svc (prevents QUIC/H3 bypass),
// Strict-Transport-Security (prevents dynamic HSTS lock on non-preload sites),
// and Public-Key-Pins, and audits Set-Cookie multi-value preservation.
func sanitizeMITMResponse(resp *http.Response) (altSvcRemoved bool, setCookieCount int) {
	if resp == nil || resp.Header == nil {
		return false, 0
	}
	if len(resp.Header.Values("Alt-Svc")) > 0 {
		resp.Header.Del("Alt-Svc")
		altSvcRemoved = true
	}
	var hstsRemoved bool
	if len(resp.Header.Values("Strict-Transport-Security")) > 0 {
		resp.Header.Del("Strict-Transport-Security")
		hstsRemoved = true
	}
	if len(resp.Header.Values("Public-Key-Pins")) > 0 {
		resp.Header.Del("Public-Key-Pins")
	}
	setCookieCount = len(resp.Header.Values("Set-Cookie"))
	RecordHeaderAuditEx(altSvcRemoved, hstsRemoved, setCookieCount)
	return altSvcRemoved, setCookieCount
}

func responseHasNoBody(resp *http.Response) bool {
	if resp == nil {
		return true
	}
	if resp.Request != nil && resp.Request.Method == http.MethodHead {
		return true
	}
	if (resp.StatusCode >= 100 && resp.StatusCode < 200) ||
		resp.StatusCode == http.StatusNoContent ||
		resp.StatusCode == http.StatusNotModified {
		return true
	}
	return false
}

// writeHTTPResponsePreserveMulti writes an HTTP/1.1 response to w while
// stripping Alt-Svc/HSTS/HPKP, preserving every Set-Cookie header line via Add,
// and streaming large bodies (such as video segments) via a pooled 256KB buffer.
func writeHTTPResponsePreserveMulti(w io.Writer, resp *http.Response) error {
	cleanHeader := make(http.Header, len(resp.Header))
	copyHeaderPreserveMulti(cleanHeader, resp.Header)
	clean := &http.Response{
		Status:           resp.Status,
		StatusCode:       resp.StatusCode,
		Proto:            "HTTP/1.1",
		ProtoMajor:       1,
		ProtoMinor:       1,
		Header:           cleanHeader,
		ContentLength:    resp.ContentLength,
		TransferEncoding: resp.TransferEncoding,
		Close:            resp.Close,
		Uncompressed:     resp.Uncompressed,
	}
	sanitizeMITMResponse(clean)

	isChunked := len(resp.TransferEncoding) > 0 && strings.EqualFold(resp.TransferEncoding[0], "chunked")
	if isChunked && cleanHeader.Get("Transfer-Encoding") == "" {
		cleanHeader.Add("Transfer-Encoding", "chunked")
	}
	if !isChunked && resp.ContentLength >= 0 && cleanHeader.Get("Content-Length") == "" {
		cleanHeader.Add("Content-Length", fmt.Sprintf("%d", resp.ContentLength))
	}
	if resp.Close && cleanHeader.Get("Connection") == "" {
		cleanHeader.Add("Connection", "close")
	}

	statusText := resp.Status
	if statusText == "" {
		statusText = fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}

	bw := bufio.NewWriterSize(w, 64*1024)
	if _, err := fmt.Fprintf(bw, "HTTP/1.1 %s\r\n", statusText); err != nil {
		return err
	}
	if err := cleanHeader.Write(bw); err != nil {
		return err
	}
	if _, err := bw.WriteString("\r\n"); err != nil {
		return err
	}

	if responseHasNoBody(resp) || resp.Body == nil {
		return bw.Flush()
	}
	if err := bw.Flush(); err != nil {
		return err
	}

	bp := mitmCopyBufPool.Get().(*[]byte)
	defer mitmCopyBufPool.Put(bp)
	buf := *bp

	if isChunked {
		cw := httputil.NewChunkedWriter(bw)
		if _, err := io.CopyBuffer(cw, resp.Body, buf); err != nil {
			_ = cw.Close()
			return err
		}
		if err := cw.Close(); err != nil {
			return err
		}
		if _, err := bw.WriteString("\r\n"); err != nil {
			return err
		}
		return bw.Flush()
	}

	if resp.ContentLength >= 0 {
		if resp.ContentLength == 0 {
			return nil
		}
		_, err := io.CopyBuffer(w, io.LimitReader(resp.Body, resp.ContentLength), buf)
		return err
	}

	_, err := io.CopyBuffer(w, resp.Body, buf)
	return err
}

// newNoH2Transport creates an HTTP/1.1-only http.Transport reusing an already
// dialed/verified upstream TLS connection (avoids h2 421 Misdirected Request on
// GFE g.cn and cross-border head-of-line stalls on GitHub).
func newNoH2Transport(conn net.Conn) *http.Transport {
	return &http.Transport{
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return conn, nil
		},
		ForceAttemptHTTP2: false,
		TLSNextProto:      make(map[string]func(string, *tls.Conn) http.RoundTripper),
		MaxConnsPerHost:   8,
		MaxIdleConns:      8,
		DisableKeepAlives: false,
	}
}

// serveMITMHTTP1 serves a decrypted MITM tunnel as HTTP/1.1 with:
//   - Alt-Svc removal on every response
//   - Multi-value Set-Cookie preservation (iterated Add)
//   - WebSocket 101 Switching Protocols bidirectional splice
//   - GitHub codeload redirect interning (when matchedHook != nil)
//   - Google login trace recording + Sticky GFE rotation on 302 -> /sorry/index
func (s *ProxyServer) serveMITMHTTP1(
	client, remote net.Conn,
	host, clientAddr, remoteIP string,
	matchedHook tunnelHook,
	ctx context.Context,
) {
	s.serveMITMHTTP1WithTrace(client, remote, host, clientAddr, remoteIP, matchedHook, ctx, nil)
}

func (s *ProxyServer) serveMITMHTTP1WithTrace(
	client, remote net.Conn,
	host, clientAddr, remoteIP string,
	matchedHook tunnelHook,
	ctx context.Context,
	updateRaw func(func(*RawConnectEvent)),
) {
	defer client.Close()
	defer remote.Close()

	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return
	}
	if ctx.Done() != nil {
		stop := context.AfterFunc(ctx, func() {
			_ = client.Close()
			_ = remote.Close()
		})
		defer stop()
	}

	idle := s.effectiveIdleTimeout()
	idleClient := newIdleDeadlineConn(client, idle)
	idleRemote := newIdleDeadlineConn(remote, idle)

	cbr := s.getGitHubReader(idleClient)
	defer s.putGitHubReader(cbr)
	rbr := getMITMStreamReader(idleRemote)
	defer putMITMStreamReader(rbr)

	isGFE := isGFEHost(host)

	for {
		_ = client.SetReadDeadline(time.Now().Add(idle))
		req, err := http.ReadRequest(cbr)
		if err != nil {
			return
		}

		reqPath := req.URL.RequestURI()
		var resp *http.Response
		if matchedHook != nil && matchedHook.interceptsH1() {
			resp, err = s.githubRoundTrip(ctx, req, idleRemote, rbr, host, clientAddr)
		} else {
			if err = req.Write(idleRemote); err == nil {
				resp, err = http.ReadResponse(rbr, req)
			}
		}
		_ = req.Body.Close()
		if err != nil {
			logger.Upstream().Debug("mitm h1 round-trip failed", "host", host, "path", reqPath, "error", err)
			if updateRaw != nil {
				updateRaw(func(ev *RawConnectEvent) {
					ev.UpstreamErr = truncateDiag(err.Error(), 140)
					ev.HTTPStatus = http.StatusBadGateway
				})
			}
			RecordUnmatchedOrFailedHost(host, "failed", err.Error())
			if isGFE {
				RotateStickyGFEIP(gfeIPPool, remoteIP)
				RecordGoogleLoginTrace(host, reqPath, 0, "", 0, remoteIP, err.Error())
			}
			writeMITMBadGateway(idleClient, host, err)
			return
		}

		if updateRaw != nil {
			status := resp.StatusCode
			updateRaw(func(ev *RawConnectEvent) {
				ev.HTTPStatus = status
			})
		}

		loc := resp.Header.Get("Location")
		setCookieCnt := len(resp.Header.Values("Set-Cookie"))
		if isGFE || isGoogleLoginTraceTarget(host, reqPath) {
			RecordGoogleLoginTrace(host, reqPath, resp.StatusCode, loc, setCookieCnt, remoteIP, "")
			if resp.StatusCode >= 300 && resp.StatusCode < 400 && strings.Contains(strings.ToLower(loc), "/sorry/index") {
				newIP := RotateStickyGFEIP(gfeIPPool, remoteIP)
				logger.Upstream().Warn("GFE /sorry/index detected, rotating sticky IP", "host", host, "old_ip", remoteIP, "new_ip", newIP)
			}
		}

		isUpgrade := resp.StatusCode == http.StatusSwitchingProtocols
		writeErr := writeHTTPResponsePreserveMulti(idleClient, resp)
		_ = resp.Body.Close()
		if writeErr != nil {
			return
		}
		if isUpgrade {
			s.tunnel(newGitHubBufferedConn(idleClient, cbr), newGitHubBufferedConn(idleRemote, rbr))
			return
		}
		if req.Close || resp.Close {
			return
		}
	}
}

// remoteIPFromConn extracts the peer IP string from a net.Conn (empty if unavailable).
func remoteIPFromConn(c net.Conn) string {
	if c == nil || c.RemoteAddr() == nil {
		return ""
	}
	h, _, err := net.SplitHostPort(c.RemoteAddr().String())
	if err != nil {
		return c.RemoteAddr().String()
	}
	return h
}

// peekIsHTTPRequest checks if the next buffered byte on a bufio.Reader starts
// an ASCII HTTP method letter (for test compatibility with raw non-HTTP pipes).
func peekIsHTTPRequest(br *bufio.Reader) bool {
	b, err := br.Peek(1)
	if err != nil || len(b) == 0 {
		return true
	}
	c := b[0]
	return c >= 'A' && c <= 'Z'
}
