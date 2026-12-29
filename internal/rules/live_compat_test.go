package rules

import (
	"testing"
)

func TestParseCealingHostJSON_BracketedIPv6AndChromiumSyntax(t *testing.T) {
	sample := `[
		[["gemini.google.com", "geminiweb-pa.clients6.google.com"], "", "47.102.115.14"],
		[["*.buy.yahoo.com"], "buy.yahoo.com", "[2a01:4f8:c2c:123f:64:5:2bd5:bab3]"],
		[["*.yahoo.com^*.media.yahoo.com", "s.yimg.com"], "www.yahoo.com", "[2a01:4f8:c2c:123f:64:5:b4de:6dfb]"],
		[["*wikipedia.org", "*wikimedia.org^lists.wikimedia.org"], "", "185.15.59.224"],
		[["disney.*.edge.bamgrid.com", "www.disneyplus.com"], "disney.images.edge.bamgrid.com", "[2a01:4f8:c2c:123f:64:5:36e6:4744]"],
		[["x.com", "*.x.com", "*twitter.com"], "", "151.101.2.146"]
	]`
	ov, err := ParseCealingHostJSON([]byte(sample))
	if err != nil {
		t.Fatalf("ParseCealingHostJSON failed on upstream-style payload: %v", err)
	}

	// Dead Gemini IP skipped so built-in *google.com GFE wins.
	if got, ok := ov.Hosts["gemini.google.com"]; ok {
		t.Fatalf("expected dead Gemini IP to be skipped, got %q", got)
	}
	if _, ok := ov.AlterHostname["gemini.google.com"]; ok {
		t.Fatalf("expected dead Gemini AlterHostname override to be skipped")
	}

	// Bracketed IPv6 hosts dropped from Hosts while AlterHostname kept.
	if _, ok := ov.Hosts["*.buy.yahoo.com"]; ok {
		t.Fatalf("expected bracketed IPv6 host dropped from Hosts")
	}
	if got := ov.AlterHostname["*.buy.yahoo.com"]; got != "buy.yahoo.com" {
		t.Fatalf("AlterHostname[*.buy.yahoo.com] = %q, want buy.yahoo.com", got)
	}

	// Inline ^ exclusion stripped cleanly, base rule kept.
	if got := ov.Hosts["*.yahoo.com"]; got != "" {
		t.Fatalf("expected *.yahoo.com IPv6 host dropped, got %q", got)
	}
	if got := ov.AlterHostname["*.yahoo.com"]; got != "www.yahoo.com" {
		t.Fatalf("AlterHostname[*.yahoo.com] = %q, want www.yahoo.com", got)
	}
	if got := ov.Hosts["*wikimedia.org"]; got != "185.15.59.224" {
		t.Fatalf("Hosts[*wikimedia.org] = %q, want 185.15.59.224", got)
	}

	// Middle wildcard skipped without aborting file; sibling host kept.
	if _, ok := ov.AlterHostname["disney.*.edge.bamgrid.com"]; ok {
		t.Fatalf("expected middle wildcard skipped")
	}
	if got := ov.AlterHostname["www.disneyplus.com"]; got != "disney.images.edge.bamgrid.com" {
		t.Fatalf("sibling host AlterHostname = %q", got)
	}
}

func TestBuiltinRules_GoogleGeminiAndXIgnoreExpiry(t *testing.T) {
	r, err := LoadRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{
		"gemini.google.com",
		"accounts.google.com",
		"mail.google.com",
		"oauth2.googleapis.com",
		"www.googleapis.com",
		"content.googleapis.com",
		"lh3.googleusercontent.com",
	} {
		if ip, ok := r.GetHost(host); !ok || ip != "64.233.160.142" {
			t.Errorf("GetHost(%s) = (%q, %v), want (64.233.160.142, true)", host, ip, ok)
		}
		if sni, ok := r.GetAlterHostname(host); !ok || sni != "g.cn" {
			t.Errorf("GetAlterHostname(%s) = (%q, %v), want (g.cn, true)", host, sni, ok)
		}
	}
	for _, host := range []string{"x.com", "api.x.com", "twitter.com", "api.twitter.com", "t.co"} {
		if !r.GetIgnoreExpiry(host) {
			t.Errorf("expected IgnoreExpiry(%s) == true", host)
		}
	}
}
