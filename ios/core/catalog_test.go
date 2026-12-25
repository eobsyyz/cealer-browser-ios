package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/xihale/snirect/internal/mobilebridge"
)

func TestGetRulesCatalog(t *testing.T) {
	dir := t.TempDir()
	eng := &coreEngine{dataDir: dir}

	raw := eng.getRulesCatalog()
	var resp ruleCatalogResponse
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("unmarshal catalog: %v", err)
	}
	if !resp.OK {
		t.Fatalf("expected ok catalog, got error: %s", resp.Error)
	}
	if len(resp.Entries) == 0 {
		t.Fatalf("expected non-empty catalog entries")
	}
	if resp.CacheExists {
		t.Fatalf("expected cache_exists=false initially")
	}

	// Write a valid upstream cache snapshot and verify metadata is populated.
	cachePath := filepath.Join(dir, mobilebridge.UpstreamCacheFilename)
	sample := []byte(`[[["*example-cealer.test"],"","1.2.3.4"]]`)
	if err := os.WriteFile(cachePath, sample, 0o600); err != nil {
		t.Fatalf("write cache: %v", err)
	}

	raw2 := eng.getRulesCatalog()
	var resp2 ruleCatalogResponse
	if err := json.Unmarshal([]byte(raw2), &resp2); err != nil {
		t.Fatalf("unmarshal catalog with cache: %v", err)
	}
	if !resp2.CacheExists || resp2.CacheSizeBytes != int64(len(sample)) || resp2.CacheSHA256Short == "" {
		t.Fatalf("unexpected cache metadata: %+v", resp2)
	}
}
