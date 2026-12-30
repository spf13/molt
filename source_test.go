package molt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestGitHubSourceETagAndTokenSecurity(t *testing.T) {
	const wantETag = `"etag-v0.2.0"`
	var gotAuth atomic.Value
	var gotIfNoneMatch atomic.Value

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
		gotIfNoneMatch.Store(r.Header.Get("If-None-Match"))

		if r.URL.Path != "/repos/acme/tool/releases/latest" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("If-None-Match") == wantETag {
			w.Header().Set("ETag", wantETag)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", wantETag)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v0.2.0",
			"body":     "release notes",
			"html_url": "https://github.com/acme/tool/releases/tag/v0.2.0",
			"assets": []map[string]any{
				{"name": "tool_0.2.0_linux_x86_64.tar.gz", "browser_download_url": "https://example.com/linux.tar.gz"},
				{"name": "tool_0.2.0_macos_aarch64.tar.gz", "browser_download_url": "https://example.com/macos.tar.gz"},
				{"name": "tool_0.2.0_windows_amd64.zip", "browser_download_url": "https://example.com/windows.zip"},
				{"name": "checksums.txt", "browser_download_url": "https://example.com/checksums.txt"},
				{"name": "checksums.txt.sig", "browser_download_url": "https://example.com/checksums.txt.sig"},
			},
		})
	}))
	defer srv.Close()

	src, err := NewGitHubSource(GitHubConfig{
		Owner:      "acme",
		Repo:       "tool",
		BaseURL:    srv.URL,
		Token:      "secret-token",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewGitHubSource: %v", err)
	}

	rel, err := src.Latest(t.Context(), CheckRequest{})
	if err != nil {
		t.Fatalf("Latest: %v", err)
	}
	if rel.NotModified {
		t.Fatalf("first call unexpectedly NotModified")
	}
	if rel.Version.String() != "v0.2.0" {
		t.Fatalf("Version = %s, want v0.2.0", rel.Version)
	}
	if rel.ETag != wantETag {
		t.Fatalf("ETag = %q, want %q", rel.ETag, wantETag)
	}
	if gotAuth.Load() != "Bearer secret-token" {
		t.Fatalf("Authorization over HTTPS = %v, want Bearer secret-token", gotAuth.Load())
	}
	if rel.ChecksumsAsset == nil || rel.SignatureAsset == nil {
		t.Fatalf("expected ChecksumsAsset and SignatureAsset to be populated")
	}

	// Second call with ETag -> 304 Not Modified.
	rel304, err := src.Latest(t.Context(), CheckRequest{ETag: wantETag})
	if err != nil {
		t.Fatalf("Latest(ETag): %v", err)
	}
	if !rel304.NotModified {
		t.Fatalf("expected NotModified=true on 304")
	}
	if gotIfNoneMatch.Load() != wantETag {
		t.Fatalf("If-None-Match = %v, want %q", gotIfNoneMatch.Load(), wantETag)
	}
}

func TestPlainHTTPRefusedAndTokenNeverSentOverHTTP(t *testing.T) {
	var seenAuth string
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v0.2.0",
			"assets":   []map[string]any{},
		})
	}))
	defer plainSrv.Close()

	// Default rejects plain http://
	if _, err := NewGitHubSource(GitHubConfig{
		Owner:   "acme",
		Repo:    "tool",
		BaseURL: plainSrv.URL,
	}); !errors.Is(err, ErrInsecureURL) {
		t.Fatalf("NewGitHubSource(http) err = %v, want ErrInsecureURL", err)
	}

	if _, err := NewManifestSource(ManifestConfig{
		URL: plainSrv.URL + "/manifest.json",
	}); !errors.Is(err, ErrInsecureURL) {
		t.Fatalf("NewManifestSource(http) err = %v, want ErrInsecureURL", err)
	}

	// Even with AllowInsecureHTTP: true, Token must NEVER be sent over plain HTTP.
	src, err := NewGitHubSource(GitHubConfig{
		Owner:             "acme",
		Repo:              "tool",
		BaseURL:           plainSrv.URL,
		Token:             "must-not-leak",
		AllowInsecureHTTP: true,
		HTTPClient:        plainSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewGitHubSource(AllowInsecureHTTP): %v", err)
	}
	if _, err := src.Latest(t.Context(), CheckRequest{}); err != nil {
		t.Fatalf("Latest(AllowInsecureHTTP): %v", err)
	}
	if seenAuth != "" {
		t.Fatalf("Authorization leaked over plain HTTP: %q", seenAuth)
	}

	// HTTPS -> HTTP redirect must be refused when AllowInsecureHTTP is false.
	redirectSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plainSrv.URL+"/repos/acme/tool/releases/latest", http.StatusFound)
	}))
	defer redirectSrv.Close()

	redirSrc, err := NewGitHubSource(GitHubConfig{
		Owner:      "acme",
		Repo:       "tool",
		BaseURL:    redirectSrv.URL,
		HTTPClient: redirectSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewGitHubSource(redirect): %v", err)
	}
	if _, err := redirSrc.Latest(t.Context(), CheckRequest{}); !errors.Is(err, ErrInsecureURL) {
		t.Fatalf("HTTPS->HTTP redirect err = %v, want ErrInsecureURL", err)
	}
}

func TestMatchAssetOSArch(t *testing.T) {
	assets := []Asset{
		{Name: "app_1.0.0_darwin_arm64.tar.gz", URL: "https://example.com/1"},
		{Name: "app_1.0.0_macos_universal.tar.gz", URL: "https://example.com/2"},
		{Name: "app_1.0.0_linux_x86_64.tar.gz", URL: "https://example.com/3"},
		{Name: "app_1.0.0_linux_aarch64.tar.gz", URL: "https://example.com/4"},
		{Name: "app_1.0.0_windows_amd64.zip", URL: "https://example.com/5"},
		{Name: "checksums.txt", URL: "https://example.com/cs", Kind: AssetKindChecksum},
		{Name: "checksums.txt.sig", URL: "https://example.com/sig", Kind: AssetKindSig},
	}

	tests := []struct {
		goos, goarch string
		wantName     string
	}{
		{"darwin", "arm64", "app_1.0.0_darwin_arm64.tar.gz"},
		{"darwin", "amd64", "app_1.0.0_macos_universal.tar.gz"},
		{"linux", "amd64", "app_1.0.0_linux_x86_64.tar.gz"},
		{"linux", "arm64", "app_1.0.0_linux_aarch64.tar.gz"},
		{"windows", "amd64", "app_1.0.0_windows_amd64.zip"},
	}

	for _, tc := range tests {
		t.Run(tc.goos+"_"+tc.goarch, func(t *testing.T) {
			got, err := MatchAsset(assets, tc.goos, tc.goarch, "app")
			if err != nil {
				t.Fatalf("MatchAsset(%s/%s): %v", tc.goos, tc.goarch, err)
			}
			if got.Name != tc.wantName {
				t.Fatalf("got %q, want %q", got.Name, tc.wantName)
			}
		})
	}

	// Ensure "darwin" asset never matches "windows".
	onlyDarwin := []Asset{{Name: "app_1.0.0_darwin_amd64.tar.gz", URL: "https://example.com/d"}}
	if _, err := MatchAsset(onlyDarwin, "windows", "amd64", "app"); !errors.Is(err, ErrNoMatchingAsset) {
		t.Fatalf("expected ErrNoMatchingAsset for windows against darwin asset, got %v", err)
	}

	// Ensure unsupported archive formats (.tar.xz, .gz, .bz2, .7z, .tar.zst) are never
	// misclassified as raw binaries and copied over the user's executable.
	unsupported := []Asset{
		{Name: "app_1.0.0_linux_amd64.tar.xz", URL: "https://example.com/1"},
		{Name: "app_1.0.0_linux_amd64.gz", URL: "https://example.com/2"},
		{Name: "app_1.0.0_linux_amd64.tar.zst", URL: "https://example.com/3"},
		{Name: "app_1.0.0_linux_amd64.7z", URL: "https://example.com/4"},
	}
	if _, err := MatchAsset(unsupported, "linux", "amd64", "app"); !errors.Is(err, ErrNoMatchingAsset) {
		t.Fatalf("expected ErrNoMatchingAsset for unsupported archive suffixes, got %v", err)
	}

	// Extensionless raw binaries and .exe must still match.
	rawAssets := []Asset{
		{Name: "app_linux_amd64", URL: "https://example.com/raw"},
		{Name: "app_windows_amd64.exe", URL: "https://example.com/win.exe"},
	}
	if got, err := MatchAsset(rawAssets, "linux", "amd64", "app"); err != nil || got.Format != AssetFormatRaw {
		t.Fatalf("raw linux binary match failed: got=%+v err=%v", got, err)
	}
	if got, err := MatchAsset(rawAssets, "windows", "amd64", "app"); err != nil || got.Format != AssetFormatRaw {
		t.Fatalf("raw windows .exe match failed: got=%+v err=%v", got, err)
	}
}

func TestManifestSourceHeaderFuncAndETag(t *testing.T) {
	const wantETag = `"manifest-v2"`
	var seenBearer, seenCustom atomic.Value

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenBearer.Store(r.Header.Get("Authorization"))
		seenCustom.Store(r.Header.Get("X-Channel"))
		if r.Header.Get("If-None-Match") == wantETag {
			w.Header().Set("ETag", wantETag)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", wantETag)
		_ = json.NewEncoder(w).Encode(Manifest{
			Version:         "v0.3.0",
			UpgradeRequired: true,
			Assets: []Asset{
				{Name: "tool_linux_amd64.tar.gz", URL: "https://example.com/tool.tar.gz", SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
			},
		})
	}))
	defer srv.Close()

	src, err := NewManifestSource(ManifestConfig{
		URL:        srv.URL + "/manifest.json",
		HTTPClient: srv.Client(),
		HeaderFunc: func(ctx context.Context) (http.Header, error) {
			h := make(http.Header)
			h.Set("Authorization", "Bearer custom-license-token")
			h.Set("X-Channel", "stable")
			return h, nil
		},
	})
	if err != nil {
		t.Fatalf("NewManifestSource: %v", err)
	}

	rel, err := src.Latest(t.Context(), CheckRequest{})
	if err != nil {
		t.Fatalf("Latest: %v", err)
	}
	if rel.Version.String() != "v0.3.0" || !rel.UpgradeRequired {
		t.Fatalf("unexpected release: %+v", rel)
	}
	if len(rel.ManifestBytes) == 0 {
		t.Fatalf("expected ManifestBytes to be captured for signature verification")
	}
	if seenBearer.Load() != "Bearer custom-license-token" || seenCustom.Load() != "stable" {
		t.Fatalf("headers not forwarded: auth=%v custom=%v", seenBearer.Load(), seenCustom.Load())
	}

	rel304, err := src.Latest(t.Context(), CheckRequest{ETag: wantETag})
	if err != nil {
		t.Fatalf("Latest(ETag): %v", err)
	}
	if !rel304.NotModified {
		t.Fatalf("expected 304 NotModified")
	}
}

func TestSafeHTTPClientDefaultTimeoutAndDownloadStreaming(t *testing.T) {
	if got := safeHTTPClient(nil, false).Timeout; got != defaultHTTPTimeout {
		t.Fatalf("safeHTTPClient(nil).Timeout = %v, want %v", got, defaultHTTPTimeout)
	}
	if got := safeHTTPClient(&http.Client{}, false).Timeout; got != defaultHTTPTimeout {
		t.Fatalf("safeHTTPClient(zero Timeout).Timeout = %v, want %v", got, defaultHTTPTimeout)
	}
	if got := safeHTTPClient(&http.Client{Timeout: 7 * time.Second}, false).Timeout; got != 7*time.Second {
		t.Fatalf("safeHTTPClient(explicit 7s).Timeout = %v, want 7s", got)
	}

	dl := safeDownloadClient(&http.Client{}, false)
	if dl.Timeout != 0 {
		t.Fatalf("safeDownloadClient(zero Timeout).Timeout = %v, want 0 (streaming safe)", dl.Timeout)
	}
	tr, ok := dl.Transport.(*http.Transport)
	if !ok || tr.ResponseHeaderTimeout != defaultHTTPTimeout {
		t.Fatalf("safeDownloadClient ResponseHeaderTimeout = %v, want %v", tr, defaultHTTPTimeout)
	}
	if got := safeDownloadClient(&http.Client{Timeout: 12 * time.Second}, false).Timeout; got != 12*time.Second {
		t.Fatalf("safeDownloadClient(explicit 12s).Timeout = %v, want 12s", got)
	}

	// Behavior check: ManifestSource.Latest must enforce whole-request client timeout
	// even after headers are flushed and the body stalls.
	releaseStall := make(chan struct{})
	stallSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-releaseStall
	}))
	defer func() {
		close(releaseStall)
		stallSrv.Close()
	}()

	// Default zero-timeout base client gets defaultHTTPTimeout on Latest client.
	defaultSrc, err := NewManifestSource(ManifestConfig{
		URL:        stallSrv.URL + "/manifest.json",
		HTTPClient: stallSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewManifestSource(default): %v", err)
	}
	if defaultSrc.client.Timeout != defaultHTTPTimeout {
		t.Fatalf("ManifestSource.client.Timeout = %v, want %v", defaultSrc.client.Timeout, defaultHTTPTimeout)
	}

	// With a short client timeout, Latest aborts when the server stalls mid-body.
	shortClient := *stallSrv.Client()
	shortClient.Timeout = 100 * time.Millisecond
	shortSrc, err := NewManifestSource(ManifestConfig{
		URL:        stallSrv.URL + "/manifest.json",
		HTTPClient: &shortClient,
	})
	if err != nil {
		t.Fatalf("NewManifestSource(short): %v", err)
	}
	if _, err := shortSrc.Latest(t.Context(), CheckRequest{}); err == nil {
		t.Fatalf("ManifestSource.Latest unexpectedly succeeded against stalled body")
	}
}

func TestDownloadBodyIdleTimeout(t *testing.T) {
	releaseStall := make(chan struct{})
	stallSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-releaseStall
	}))
	t.Cleanup(func() {
		select {
		case <-releaseStall:
		default:
			close(releaseStall)
		}
		stallSrv.Close()
	})

	src, err := NewManifestSource(ManifestConfig{
		URL:        stallSrv.URL + "/manifest.json",
		HTTPClient: stallSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewManifestSource: %v", err)
	}
	src.downloadIdleTimeout = 100 * time.Millisecond

	start := time.Now()
	rc, err := src.Open(t.Context(), Asset{Name: "asset.bin", URL: stallSrv.URL + "/asset.bin"})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = rc.Close() }()

	_, err = io.ReadAll(rc)
	if err == nil {
		t.Fatal("expected stalled download body to fail after idle timeout")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("stalled body read took %v, want ~100ms idle timeout", elapsed)
	}
}

func TestDownloadBodyIdleTimeoutResetsOnProgress(t *testing.T) {
	const chunks = 8
	chunk := make([]byte, 4)
	for i := range chunk {
		chunk[i] = byte('a' + i)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		for range chunks {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
			time.Sleep(40 * time.Millisecond)
		}
	}))
	t.Cleanup(srv.Close)

	src, err := NewManifestSource(ManifestConfig{
		URL:        srv.URL + "/manifest.json",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewManifestSource: %v", err)
	}
	src.downloadIdleTimeout = 100 * time.Millisecond

	start := time.Now()
	rc, err := src.Open(t.Context(), Asset{Name: "asset.bin", URL: srv.URL + "/asset.bin"})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = rc.Close() }()

	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("flowing download failed after %v: %v", time.Since(start), err)
	}
	if want := strings.Repeat(string(chunk), chunks); string(got) != want {
		t.Fatalf("got %d bytes %q, want %d bytes", len(got), got, len(want))
	}
	if elapsed := time.Since(start); elapsed <= 100*time.Millisecond {
		t.Fatalf("download finished in %v; want > idle timeout so the reset path is exercised", elapsed)
	}
}

func TestGitHubSourceListPaginationLinkNext(t *testing.T) {
	var pageCalls atomic.Int32
	var page2ETag atomic.Value
	var srv *httptest.Server

	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/acme/tool/releases" {
			http.NotFound(w, r)
			return
		}
		page := r.URL.Query().Get("page")
		pageCalls.Add(1)

		switch page {
		case "", "1":
			w.Header().Set("ETag", `"page1-etag"`)
			w.Header().Set("Link", fmt.Sprintf(`<%s/repos/acme/tool/releases?per_page=30&page=2>; rel="next", <%s/repos/acme/tool/releases?per_page=30&page=3>; rel="last"`, srv.URL, srv.URL))
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"tag_name": "v0.1.0", "assets": []map[string]any{}},
				{"tag_name": "v0.2.0-beta.1", "prerelease": true, "assets": []map[string]any{}},
			})
		case "2":
			page2ETag.Store(r.Header.Get("If-None-Match"))
			w.Header().Set("Link", fmt.Sprintf(`<%s/repos/acme/tool/releases?per_page=30&page=3>; rel="next"`, srv.URL))
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"tag_name": "v0.3.0-rc.1", "prerelease": true, "assets": []map[string]any{}},
			})
		case "3":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"tag_name": "v0.3.0", "assets": []map[string]any{}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	src, err := NewGitHubSource(GitHubConfig{
		Owner:              "acme",
		Repo:               "tool",
		BaseURL:            srv.URL,
		IncludePrereleases: true,
		HTTPClient:         srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewGitHubSource: %v", err)
	}

	rel, err := src.Latest(t.Context(), CheckRequest{ETag: `"stale-etag"`})
	if err != nil {
		t.Fatalf("Latest paginated: %v", err)
	}
	if rel.Version.String() != "v0.3.0" {
		t.Fatalf("Version = %s, want v0.3.0 from page 3", rel.Version)
	}
	if rel.ETag != `"page1-etag"` {
		t.Fatalf("ETag = %q, want page 1 ETag", rel.ETag)
	}
	if pageCalls.Load() != 3 {
		t.Fatalf("pageCalls = %d, want 3", pageCalls.Load())
	}
	if got := page2ETag.Load(); got != "" {
		t.Fatalf("page 2 unexpectedly received If-None-Match = %q", got)
	}

	// Cross-origin Link: rel="next" must be refused so tokens cannot leak.
	badLinkSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", `<https://evil.example.com/releases?page=2>; rel="next"`)
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"tag_name": "v0.1.0", "assets": []map[string]any{}},
		})
	}))
	defer badLinkSrv.Close()

	badSrc, err := NewGitHubSource(GitHubConfig{
		Owner:              "acme",
		Repo:               "tool",
		BaseURL:            badLinkSrv.URL,
		Token:              "secret-token",
		IncludePrereleases: true,
		HTTPClient:         badLinkSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewGitHubSource(badLink): %v", err)
	}
	if _, err := badSrc.Latest(t.Context(), CheckRequest{}); !errors.Is(err, ErrInsecureURL) {
		t.Fatalf("cross-origin Link next err = %v, want ErrInsecureURL", err)
	}
}
