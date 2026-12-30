package proxy

import (
	"net"
	"strings"
	"sync"
)

type ipFallbackPool struct {
	match func(host string) bool
	ips   []string
}

func isGitHubPrimaryHost(h string) bool {
	h = normalizeFallbackHost(h)
	switch h {
	case "github.com", "www.github.com", "api.github.com", "gist.github.com",
		"codeload.github.com", "uploads.github.com", "upload.github.com",
		"collector.github.com", "alive.github.com", "education.github.com",
		"status.github.com":
		return true
	default:
		return false
	}
}

func classifyRuleGroup(host string) string {
	h := normalizeFallbackHost(host)
	switch {
	case h == diagVirtualHost:
		return "LOCAL_DIAG"
	case isGitHubPrimaryHost(h):
		return "GITHUB_PRIMARY"
	case h == "docs.github.com" || h == "githubassets.com" || strings.HasSuffix(h, ".githubassets.com") ||
		h == "githubusercontent.com" || strings.HasSuffix(h, ".githubusercontent.com") ||
		h == "github.io" || strings.HasSuffix(h, ".github.io") ||
		h == "githubstatus.com" || strings.HasSuffix(h, ".githubstatus.com"):
		return "GITHUB_FASTLY_STATIC"
	case isGFEHost(h):
		return "GOOGLE_GFE"
	case isXVMediaCDNHost(h):
		return "XV_MEDIA_CDN"
	case isXVWebHost(h):
		return "XV_WEB"
	case h == "x.com" || strings.HasSuffix(h, ".x.com") ||
		h == "twitter.com" || strings.HasSuffix(h, ".twitter.com") ||
		h == "t.co" || strings.HasSuffix(h, ".t.co") ||
		h == "twimg.com" || strings.HasSuffix(h, ".twimg.com"):
		return "X_TWITTER"
	default:
		return "CUSTOM_OR_OTHER"
	}
}

func isXVWebHost(h string) bool {
	h = normalizeFallbackHost(h)
	return h == "xvideos.com" || strings.HasSuffix(h, ".xvideos.com") ||
		h == "xvideos.red" || strings.HasSuffix(h, ".xvideos.red") ||
		h == "xnxx.com" || strings.HasSuffix(h, ".xnxx.com")
}

func isXVMediaCDNHost(h string) bool {
	h = normalizeFallbackHost(h)
	return h == "xvideos-cdn.com" || strings.HasSuffix(h, ".xvideos-cdn.com") ||
		h == "xv-cdn.com" || strings.HasSuffix(h, ".xv-cdn.com") ||
		h == "xnxx-cdn.com" || strings.HasSuffix(h, ".xnxx-cdn.com")
}

func isMediaCDNHost(h string) bool {
	h = normalizeFallbackHost(h)
	return isXVMediaCDNHost(h) ||
		h == "googlevideo.com" || strings.HasSuffix(h, ".googlevideo.com") ||
		h == "video.twimg.com"
}

// isGitHubRecordSplitHost reports whether host should prefer real SNI +
// TLSRecordSplitConn before falling back to empty SNI. Real China device
// telemetry on v1.4.0 showed github.com (285ms vs 743ms) and
// github.githubassets.com (1791ms vs 4s timeout) both work best with split.
func isGitHubRecordSplitHost(h string) bool {
	h = normalizeFallbackHost(h)
	if isGitHubPrimaryHost(h) {
		return true
	}
	return h == "docs.github.com" ||
		h == "githubassets.com" || strings.HasSuffix(h, ".githubassets.com") ||
		h == "githubusercontent.com" || strings.HasSuffix(h, ".githubusercontent.com") ||
		h == "github.io" || strings.HasSuffix(h, ".github.io") ||
		h == "githubstatus.com" || strings.HasSuffix(h, ".githubstatus.com")
}

func isGFEHost(h string) bool {
	h = normalizeFallbackHost(h)
	return h == "google.com" || strings.HasSuffix(h, ".google.com") ||
		h == "google.com.hk" || strings.HasSuffix(h, ".google.com.hk") ||
		h == "google.co.jp" || strings.HasSuffix(h, ".google.co.jp") ||
		h == "google.com.tw" || strings.HasSuffix(h, ".google.com.tw") ||
		h == "google.com.sg" || strings.HasSuffix(h, ".google.com.sg") ||
		h == "google.co.uk" || strings.HasSuffix(h, ".google.co.uk") ||
		h == "google.co.kr" || strings.HasSuffix(h, ".google.co.kr") ||
		h == "google.co.in" || strings.HasSuffix(h, ".google.co.in") ||
		h == "google.com.au" || strings.HasSuffix(h, ".google.com.au") ||
		h == "google.com.br" || strings.HasSuffix(h, ".google.com.br") ||
		h == "google.ca" || strings.HasSuffix(h, ".google.ca") ||
		h == "google.de" || strings.HasSuffix(h, ".google.de") ||
		h == "google.fr" || strings.HasSuffix(h, ".google.fr") ||
		h == "google.it" || strings.HasSuffix(h, ".google.it") ||
		h == "google.es" || strings.HasSuffix(h, ".google.es") ||
		h == "google.nl" || strings.HasSuffix(h, ".google.nl") ||
		h == "withgoogle.com" || strings.HasSuffix(h, ".withgoogle.com") ||
		h == "gvt1.com" || strings.HasSuffix(h, ".gvt1.com") ||
		h == "gvt2.com" || strings.HasSuffix(h, ".gvt2.com") ||
		h == "gvt3.com" || strings.HasSuffix(h, ".gvt3.com") ||
		h == "g.co" || strings.HasSuffix(h, ".g.co") ||
		h == "goo.gl" || strings.HasSuffix(h, ".goo.gl") ||
		h == "recaptcha.net" || strings.HasSuffix(h, ".recaptcha.net") ||
		h == "gstatic.com" || strings.HasSuffix(h, ".gstatic.com") ||
		h == "googleapis.com" || strings.HasSuffix(h, ".googleapis.com") ||
		h == "googleusercontent.com" || strings.HasSuffix(h, ".googleusercontent.com") ||
		h == "youtube.com" || strings.HasSuffix(h, ".youtube.com") ||
		h == "youtu.be" || strings.HasSuffix(h, ".youtu.be") ||
		h == "ggpht.com" || strings.HasSuffix(h, ".ggpht.com") ||
		h == "ytimg.com" || strings.HasSuffix(h, ".ytimg.com") ||
		h == "blogger.com" || strings.HasSuffix(h, ".blogger.com") ||
		h == "android.com" || strings.HasSuffix(h, ".android.com")
}

// gfeIPPool is the ordered Google Front End IP list used by Sticky GFE routing.
var gfeIPPool = []string{
	"64.233.160.142",
	"66.102.1.84",
	"66.102.1.117",
	"66.102.1.200",
	"66.102.1.81",
	"64.233.168.107",
}

var fallbackPools = []ipFallbackPool{
	{
		match: func(h string) bool {
			return h == "github.com" || h == "www.github.com" || h == "gist.github.com" ||
				h == "education.github.com" || h == "status.github.com"
		},
		// Prioritize APAC Anycast (SG/JP) then GitHub direct 140.82.x for real SNI + TLSRecordSplitConn.
		ips: []string{
			"20.205.243.166",
			"20.27.177.113",
			"20.200.245.247",
			"140.82.114.3",
			"140.82.121.4",
			"140.82.113.4",
			"140.82.114.4",
			"140.82.112.4",
		},
	},
	{
		match: func(h string) bool { return h == "api.github.com" || h == "uploads.github.com" },
		ips: []string{
			"20.205.243.168",
			"140.82.113.5",
			"140.82.114.6",
			"140.82.121.6",
			"140.82.113.6",
		},
	},
	{
		match: func(h string) bool { return h == "codeload.github.com" || h == "upload.github.com" },
		ips: []string{
			"20.205.243.165",
			"140.82.114.10",
			"4.249.131.168",
			"140.82.121.10",
			"140.82.113.10",
		},
	},
	{
		match: func(h string) bool { return h == "alive.github.com" },
		ips: []string{
			"140.82.114.26",
			"140.82.112.26",
			"140.82.114.25",
		},
	},
	{
		match: func(h string) bool { return h == "collector.github.com" },
		// Keep collector strictly on 140.82.114.26 (serves CN=*.github.com).
		// 140.82.112.22 / 140.82.114.21 serve CN=*.actions.githubusercontent.com
		// which fails collector.github.com hostname verification.
		ips: []string{
			"140.82.114.26",
		},
	},
	{
		match: func(h string) bool { return h == "githubstatus.com" || strings.HasSuffix(h, ".githubstatus.com") },
		ips: []string{
			"185.199.109.153",
			"185.199.110.153",
			"185.199.111.153",
		},
	},
	{
		match: func(h string) bool {
			return h == "githubassets.com" || strings.HasSuffix(h, ".githubassets.com") || h == "docs.github.com"
		},
		// Fastly assets nodes serving SAN *.githubassets.com on empty SNI.
		ips: []string{
			"185.199.108.215",
			"185.199.109.215",
			"185.199.108.154",
			"185.199.109.154",
			"185.199.110.154",
			"185.199.111.154",
			"185.199.110.215",
			"185.199.111.215",
		},
	},
	{
		match: func(h string) bool {
			return h == "githubusercontent.com" || strings.HasSuffix(h, ".githubusercontent.com") ||
				h == "github.io" || strings.HasSuffix(h, ".github.io")
		},
		// Fastly Anycast 185.199.108-111.153 first (plus .133 backups); SANs cover *.githubusercontent.com & *.github.io.
		ips: []string{
			"185.199.108.153",
			"185.199.109.153",
			"185.199.110.153",
			"185.199.111.153",
			"185.199.108.133",
			"185.199.109.133",
			"185.199.110.133",
			"185.199.111.133",
		},
	},
	{
		match: isGFEHost,
		ips:   gfeIPPool,
	},
	{
		match: func(h string) bool {
			return h == "x.com" || strings.HasSuffix(h, ".x.com") ||
				h == "twitter.com" || strings.HasSuffix(h, ".twitter.com") ||
				h == "t.co" || strings.HasSuffix(h, ".t.co")
		},
		// Only Fastly IPs serving the real x.com leaf (146.75.33.140 serves
		// default.ssl.fastly.net for Reddit and fails x.com hostname match).
		ips: []string{
			"151.101.2.146",
			"151.101.66.146",
			"151.101.130.146",
			"151.101.194.146",
		},
	},
	{
		match: func(h string) bool {
			return h == "twimg.com" || strings.HasSuffix(h, ".twimg.com")
		},
		ips: []string{
			"151.101.0.159",
			"151.101.64.159",
			"151.101.128.159",
			"151.101.192.159",
			"146.75.72.157",
		},
	},
	{
		match: func(h string) bool {
			return h == "pinterest.com" || strings.HasSuffix(h, ".pinterest.com") ||
				h == "pinimg.com" || strings.HasSuffix(h, ".pinimg.com")
		},
		ips: []string{
			"151.101.0.84",
			"151.101.64.84",
			"151.101.128.84",
			"151.101.192.84",
		},
	},
	{
		match: func(h string) bool {
			return h == "reddit.com" || strings.HasSuffix(h, ".reddit.com") ||
				h == "redditstatic.com" || strings.HasSuffix(h, ".redditstatic.com") ||
				h == "redd.it" || strings.HasSuffix(h, ".redd.it") ||
				h == "redditmedia.com" || strings.HasSuffix(h, ".redditmedia.com")
		},
		ips: []string{
			"146.75.33.140",
			"151.101.1.140",
			"151.101.65.140",
			"151.101.129.140",
			"151.101.193.140",
		},
	},
	{
		match: func(h string) bool {
			return h == "pximg.net" || strings.HasSuffix(h, ".pximg.net")
		},
		ips: []string{
			"210.140.139.133",
			"210.140.139.134",
			"210.140.139.135",
		},
	},
	{
		match: isXVMediaCDNHost,
		// Prioritize CDN77 Anycast / APAC edges alongside multi-region CDN nodes.
		ips: []string{
			"195.181.174.14",
			"195.181.174.6",
			"195.181.174.10",
			"195.181.174.13",
			"195.181.174.3",
			"195.181.174.4",
			"185.152.66.15",
			"89.187.175.15",
		},
	},
	{
		match: isXVWebHost,
		ips: []string{
			"89.222.127.8",
			"89.222.127.6",
			"89.222.127.13",
			"89.222.127.12",
			"89.222.127.4",
			"152.233.101.14",
			"152.233.101.3",
			"152.233.101.12",
		},
	},
}

type routePref struct {
	ip     string
	sni    string
	hasSNI bool
}

var (
	preferredIPMu    sync.RWMutex
	preferredIPMap   = make(map[string]string)
	preferredRouteMp = make(map[string]routePref)
)

func normalizeFallbackHost(host string) string {
	host = strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// FallbackIPsForHost returns ordered candidate IPs for host, promoting any
// recently working IP first, followed by primaryIP, then the verified pool.
// If the host has no fallback pool, it returns nil.
func FallbackIPsForHost(host, primaryIP string) []string {
	h := normalizeFallbackHost(host)
	if h == "" {
		return nil
	}
	var pool []string
	for _, p := range fallbackPools {
		if p.match(h) {
			pool = p.ips
			break
		}
	}
	if len(pool) == 0 {
		return nil
	}

	seen := make(map[string]struct{}, len(pool)+2)
	out := make([]string, 0, len(pool)+2)
	add := func(ip string) {
		ip = strings.TrimSpace(ip)
		if ip == "" || net.ParseIP(ip) == nil {
			return
		}
		if _, exists := seen[ip]; exists {
			return
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}

	preferredIPMu.RLock()
	pref := preferredIPMap[h]
	preferredIPMu.RUnlock()

	add(pref)
	add(primaryIP)
	for _, ip := range pool {
		add(ip)
	}
	return out
}

// RecordWorkingIP caches the last reachable IP for host so subsequent dials
// try it first on the user's current network.
func RecordWorkingIP(host, ip string) {
	h := normalizeFallbackHost(host)
	ip = strings.TrimSpace(ip)
	if h == "" || ip == "" || net.ParseIP(ip) == nil {
		return
	}
	preferredIPMu.Lock()
	preferredIPMap[h] = ip
	if cur, ok := preferredRouteMp[h]; ok && cur.ip != ip {
		delete(preferredRouteMp, h)
	}
	preferredIPMu.Unlock()
}

// RecordWorkingRoute caches both the winning IP and effective SNI mode for host.
func RecordWorkingRoute(host, ip, sni string) {
	h := normalizeFallbackHost(host)
	ip = strings.TrimSpace(ip)
	if h == "" || ip == "" || net.ParseIP(ip) == nil {
		return
	}
	preferredIPMu.Lock()
	preferredIPMap[h] = ip
	preferredRouteMp[h] = routePref{ip: ip, sni: sni, hasSNI: true}
	preferredIPMu.Unlock()
}

// PreferredRoute returns the cached winning (ip, sni) pair for host, if any.
func PreferredRoute(host string) (ip, sni string, ok bool) {
	h := normalizeFallbackHost(host)
	if h == "" {
		return "", "", false
	}
	preferredIPMu.RLock()
	rp, exists := preferredRouteMp[h]
	preferredIPMu.RUnlock()
	if !exists || !rp.hasSNI || rp.ip == "" {
		return "", "", false
	}
	return rp.ip, rp.sni, true
}

// ClearPreferredIPs drops all cached winning IPs and routes (e.g. on network change).
func ClearPreferredIPs() {
	preferredIPMu.Lock()
	clear(preferredIPMap)
	clear(preferredRouteMp)
	preferredIPMu.Unlock()
}
