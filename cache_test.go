package molt

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCheckCachedOptOutsZeroHTTPRequests(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	src, err := NewManifestSource(ManifestConfig{
		URL:        srv.URL + "/manifest.json",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewManifestSource: %v", err)
	}
	pub, _, _ := GenerateKeypair()

	cases := []struct {
		name    string
		version string
		isTTY   bool
		env     map[string]string
	}{
		{"NO_UPDATE_CHECK=1", "v0.1.0", true, map[string]string{"NO_UPDATE_CHECK": "1"}},
		{"MYAPP_NO_UPDATE_CHECK=1", "v0.1.0", true, map[string]string{"MYAPP_NO_UPDATE_CHECK": "1"}},
		{"CI=true", "v0.1.0", true, map[string]string{"CI": "true"}},
		{"CI=1", "v0.1.0", true, map[string]string{"CI": "1"}},
		{"GITHUB_ACTIONS=true", "v0.1.0", true, map[string]string{"GITHUB_ACTIONS": "true"}},
		{"non-TTY stderr", "v0.1.0", false, nil},
		{"dev version", "dev", true, nil},
		{"empty version", "", true, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := hits.Load()
			u, err := New(Config{
				AppName:        "myapp",
				CurrentVersion: tc.version,
				Source:         src,
				PublicKeys:     []PublicKey{{KID: "k1", Key: pub}},
				CacheDir:       t.TempDir(),
				IsTerminal:     func() bool { return tc.isTTY },
				Getenv:         func(k string) string { return tc.env[k] },
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			res, err := u.CheckCached(t.Context())
			if err != nil {
				t.Fatalf("CheckCached: %v", err)
			}
			u.Wait()
			if res.UpdateAvailable {
				t.Fatalf("expected UpdateAvailable=false when suppressed")
			}
			if hits.Load() != before {
				t.Fatalf("expected 0 HTTP requests, got %d", hits.Load()-before)
			}
		})
	}
}

func TestCheckCachedDropsVersionThePinForbids(t *testing.T) {
	cacheDir := t.TempDir()
	cachePath, err := resolveCacheFilePath("myapp", cacheDir)
	if err != nil {
		t.Fatalf("resolveCacheFilePath: %v", err)
	}
	if err := writeCacheFileAtomic(cachePath, CacheEntry{
		CheckedAt:     time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC),
		LatestVersion: "v0.9.0",
		ReleaseURL:    "https://example.invalid/v0.9.0",
	}); err != nil {
		t.Fatalf("writeCacheFileAtomic: %v", err)
	}
	src, err := NewManifestSource(ManifestConfig{URL: "https://example.invalid/manifest.json"})
	if err != nil {
		t.Fatalf("NewManifestSource: %v", err)
	}
	pub, _, _ := GenerateKeypair()
	u, err := New(Config{
		AppName:        "myapp",
		CurrentVersion: "v0.1.0",
		TargetVersion:  "v0.3.0",
		Source:         src,
		PublicKeys:     []PublicKey{{KID: "k1", Key: pub}},
		CacheDir:       cacheDir,
		CacheTTL:       24 * time.Hour,
		Now:            func() time.Time { return time.Date(2026, 6, 15, 11, 0, 0, 0, time.UTC) },
		IsTerminal:     func() bool { return true },
		Getenv:         func(string) string { return "" },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	res, err := u.CheckCached(t.Context())
	if err != nil {
		t.Fatalf("CheckCached: %v", err)
	}
	if res.UpdateAvailable || !res.Latest.IsZero() || res.ReleaseURL != "" {
		t.Fatalf("pinned-offered cache advertised latest %q (available=%v, url=%q), want nothing",
			res.Latest, res.UpdateAvailable, res.ReleaseURL)
	}
	u.Wait()
}

func TestCheckCachedRefreshTTLAndETag(t *testing.T) {
	const etag = `"cache-etag-1"`
	var hits atomic.Int32
	var got304 atomic.Int32

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("If-None-Match") == etag {
			got304.Add(1)
			w.Header().Set("ETag", etag)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		_ = json.NewEncoder(w).Encode(Manifest{
			Version: "v0.2.0",
			URL:     "https://example.com/releases/v0.2.0",
			Assets:  []Asset{},
		})
	}))
	defer srv.Close()

	src, err := NewManifestSource(ManifestConfig{
		URL:        srv.URL + "/manifest.json",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewManifestSource: %v", err)
	}
	pub, _, _ := GenerateKeypair()
	cacheDir := t.TempDir()
	now := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)

	u, err := New(Config{
		AppName:        "myapp",
		CurrentVersion: "v0.1.0",
		Source:         src,
		PublicKeys:     []PublicKey{{KID: "k1", Key: pub}},
		CacheDir:       cacheDir,
		CacheTTL:       24 * time.Hour,
		RefreshTimeout: 2 * time.Second,
		Now:            func() time.Time { return now },
		IsTerminal:     func() bool { return true },
		Getenv:         func(string) string { return "" },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// First call: cold cache, returns immediately and refreshes asynchronously.
	res1, err := u.CheckCached(t.Context())
	if err != nil {
		t.Fatalf("CheckCached #1: %v", err)
	}
	if res1.UpdateAvailable {
		t.Fatalf("cold cache should return immediately before network finishes")
	}
	u.Wait()
	if hits.Load() != 1 {
		t.Fatalf("expected 1 background HTTP request, got %d", hits.Load())
	}

	// Verify cache file permissions are 0600.
	cacheFile := filepath.Join(cacheDir, "update-check.json")
	info, err := os.Stat(cacheFile)
	if err != nil {
		t.Fatalf("stat cache file: %v", err)
	}
	// Windows has no Unix mode bits; it reports the file's own read-only flag only.
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("cache file mode = %o, want 0600", info.Mode().Perm())
	}

	// Second call within TTL: returns cached update with ZERO network requests.
	now = now.Add(1 * time.Hour)
	res2, err := u.CheckCached(t.Context())
	if err != nil {
		t.Fatalf("CheckCached #2: %v", err)
	}
	u.Wait()
	if !res2.UpdateAvailable || res2.Latest.String() != "v0.2.0" {
		t.Fatalf("expected cached update v0.2.0, got %+v", res2)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 0 additional requests within TTL, got total %d", hits.Load())
	}

	// Third call after 24h TTL: triggers ETag conditional request -> 304 Not Modified.
	now = now.Add(25 * time.Hour)
	res3, err := u.CheckCached(t.Context())
	if err != nil {
		t.Fatalf("CheckCached #3: %v", err)
	}
	u.Wait()
	if !res3.UpdateAvailable {
		t.Fatalf("stale cache should still surface cached update immediately")
	}
	if hits.Load() != 2 || got304.Load() != 1 {
		t.Fatalf("expected conditional ETag refresh (hits=%d, 304s=%d)", hits.Load(), got304.Load())
	}
}

func TestIsTerminalExcludesDevNull(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open %s: %v", os.DevNull, err)
	}
	defer func() { _ = f.Close() }()

	if IsTerminal(f) {
		t.Fatalf("IsTerminal(%s) = true, want false", os.DevNull)
	}
}

func TestCheckCachedSuppressedSkipsManagerDetection(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	src, _ := NewManifestSource(ManifestConfig{URL: srv.URL + "/m.json", HTTPClient: srv.Client()})
	pub, _, _ := GenerateKeypair()

	detectCalls := 0
	u, err := New(Config{
		AppName:        "myapp",
		CurrentVersion: "v0.1.0",
		Source:         src,
		PublicKeys:     []PublicKey{{KID: "k1", Key: pub}},
		CacheDir:       t.TempDir(),
		IsTerminal:     func() bool { return true },
		Getenv: func(k string) string {
			if k == "NO_UPDATE_CHECK" {
				return "1"
			}
			return ""
		},
		detectFn: func(string) ManagerInfo {
			detectCalls++
			return ManagerInfo{Kind: ManagerNone}
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := u.CheckCached(t.Context()); err != nil {
		t.Fatalf("CheckCached: %v", err)
	}
	u.Wait()
	if detectCalls != 0 {
		t.Fatalf("suppressed CheckCached called detectManager %d times, want 0", detectCalls)
	}
}
func TestCheckCachedConcurrentWaitDoesNotPanic(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":"v0.2.0","assets":[{"name":"myapp-linux-amd64"}]}`))
	}))
	defer srv.Close()

	src, err := NewManifestSource(ManifestConfig{
		URL:        srv.URL + "/manifest.json",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewManifestSource: %v", err)
	}
	pub, _, _ := GenerateKeypair()
	u, err := New(Config{
		AppName:        "myapp",
		CurrentVersion: "v0.1.0",
		Source:         src,
		PublicKeys:     []PublicKey{{KID: "k1", Key: pub}},
		CacheDir:       t.TempDir(),
		CacheTTL:       time.Nanosecond,
		IsTerminal:     func() bool { return true },
		Getenv:         func(string) string { return "" },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	const iterations = 2000
	var wg sync.WaitGroup
	wg.Add(5)
	go func() {
		defer wg.Done()
		for range iterations {
			_, _ = u.CheckCached(t.Context())
		}
	}()
	for range 4 {
		go func() {
			defer wg.Done()
			for range iterations {
				u.Wait()
			}
		}()
	}
	wg.Wait()
	u.Wait()
}
