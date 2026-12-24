package cobracmd_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/molt"
	"github.com/spf13/molt/cobracmd"
)

type testFixture struct {
	srv         *httptest.Server
	src         molt.Source
	pub         molt.PublicKey
	archiveName string
	newBin      []byte
	hits        *atomic.Int32
}

func newTestFixture(t *testing.T, version string) *testFixture {
	t.Helper()
	pub, priv, err := molt.GenerateKeypair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	newBin := []byte("#!/bin/sh\necho " + version + "\n")
	archiveName := fmt.Sprintf("demo_%s_%s_%s.tar.gz", strings.TrimPrefix(version, "v"), runtime.GOOS, runtime.GOARCH)
	archiveBytes := makeTarGzBytes(t, "demo", newBin)

	var hits atomic.Int32
	var srv *httptest.Server
	var manifestBytes, manifestSig []byte
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/manifest.json":
			_, _ = w.Write(manifestBytes)
		case "/manifest.json.sig":
			_, _ = w.Write(manifestSig)
		case "/dl/" + archiveName:
			_, _ = w.Write(archiveBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	doc := molt.Manifest{
		Version: version,
		URL:     srv.URL + "/releases/" + version,
		Assets: []molt.Asset{
			{
				Name:   archiveName,
				URL:    srv.URL + "/dl/" + archiveName,
				SHA256: molt.SHA256Bytes(archiveBytes),
			},
		},
	}
	manifestBytes, _ = json.Marshal(doc)
	manifestSig, _ = molt.Sign(priv, "k1", "demo", molt.MustParseVersion(version), manifestBytes)

	src, err := molt.NewManifestSource(molt.ManifestConfig{
		URL:        srv.URL + "/manifest.json",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewManifestSource: %v", err)
	}

	return &testFixture{
		srv:         srv,
		src:         src,
		pub:         molt.PublicKey{KID: "k1", Key: pub},
		archiveName: archiveName,
		newBin:      newBin,
		hits:        &hits,
	}
}

func makeTarGzBytes(t *testing.T, name string, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{
		Name:     name,
		Mode:     0o755,
		Size:     int64(len(body)),
		Typeflag: tar.TypeReg,
	})
	_, _ = tw.Write(body)
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func execRoot(t *testing.T, cfg cobracmd.Config, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	root := &cobra.Command{Use: "demo", SilenceUsage: true, SilenceErrors: true}
	root.AddCommand(cobracmd.New(cfg))
	var outBuf, errBuf bytes.Buffer
	root.SetOut(&outBuf)
	root.SetErr(&errBuf)
	root.SetArgs(append([]string{"update"}, args...))
	err = root.ExecuteContext(t.Context())
	return outBuf.String(), errBuf.String(), err
}

func TestUpdatePreviewCheckAndJSON(t *testing.T) {
	fx := newTestFixture(t, "v0.2.0")
	exePath := filepath.Join(t.TempDir(), "demo")
	orig := []byte("original-v0.1.0")
	if err := os.WriteFile(exePath, orig, 0o755); err != nil {
		t.Fatalf("write exe: %v", err)
	}

	cfg := cobracmd.Config{
		Molt: molt.Config{
			AppName:        "demo",
			CurrentVersion: "v0.1.0",
			Source:         fx.src,
			PublicKeys:     []molt.PublicKey{fx.pub},
			ExecutablePath: exePath,
		},
	}

	t.Run("--preview shows delta and writes zero disk changes", func(t *testing.T) {
		out, _, err := execRoot(t, cfg, "--preview")
		if err != nil {
			t.Fatalf("--preview error: %v", err)
		}
		if !strings.Contains(out, "v0.1.0 -> v0.2.0") || !strings.Contains(out, fx.archiveName) {
			t.Fatalf("unexpected --preview output:\n%s", out)
		}
		got, _ := os.ReadFile(exePath)
		if !bytes.Equal(got, orig) {
			t.Fatalf("--preview mutated executable on disk!")
		}
	})

	t.Run("--check prints availability", func(t *testing.T) {
		out, _, err := execRoot(t, cfg, "--check")
		if err != nil {
			t.Fatalf("--check error: %v", err)
		}
		if !strings.Contains(out, "Update available: v0.1.0 -> v0.2.0") {
			t.Fatalf("unexpected --check output: %q", out)
		}
	})

	t.Run("--check --json emits clean JSON only", func(t *testing.T) {
		out, _, err := execRoot(t, cfg, "--check", "--json")
		if err != nil {
			t.Fatalf("--check --json error: %v", err)
		}
		var res molt.CheckResult
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatalf("invalid JSON output %q: %v", out, err)
		}
		if !res.UpdateAvailable || res.Latest.String() != "v0.2.0" {
			t.Fatalf("unexpected JSON CheckResult: %+v", res)
		}
	})

	t.Run("--preview --json emits clean JSON only", func(t *testing.T) {
		out, _, err := execRoot(t, cfg, "-n", "--json")
		if err != nil {
			t.Fatalf("-n --json error: %v", err)
		}
		var plan molt.Plan
		if err := json.Unmarshal([]byte(out), &plan); err != nil {
			t.Fatalf("invalid JSON output %q: %v", out, err)
		}
		if !plan.CanApply || plan.Target.String() != "v0.2.0" {
			t.Fatalf("unexpected JSON Plan: %+v", plan)
		}
	})

	t.Run("non-interactive without --yes fails safely", func(t *testing.T) {
		_, _, err := execRoot(t, cfg)
		if err == nil || !strings.Contains(err.Error(), "--yes") {
			t.Fatalf("expected non-interactive --yes error, got %v", err)
		}
	})

	t.Run("apply with --yes --json replaces binary and emits clean JSON", func(t *testing.T) {
		out, _, err := execRoot(t, cfg, "--yes", "--json")
		if err != nil {
			t.Fatalf("--yes --json error: %v", err)
		}
		var applied molt.ApplyResult
		if err := json.Unmarshal([]byte(out), &applied); err != nil {
			t.Fatalf("invalid JSON output %q: %v", out, err)
		}
		if !applied.SignatureVerified || applied.NewVersion.String() != "v0.2.0" {
			t.Fatalf("unexpected ApplyResult: %+v", applied)
		}
		got, _ := os.ReadFile(exePath)
		if !bytes.Equal(got, fx.newBin) {
			t.Fatalf("binary not updated: %q", got)
		}
	})
}

func TestManagedInstallRefusalAndGoInstallForce(t *testing.T) {
	fx := newTestFixture(t, "v0.2.0")

	t.Run("Homebrew install refused even with --force", func(t *testing.T) {
		// Create a directory containing /Cellar/ to trigger real DetectManager.
		cellarDir := filepath.Join(t.TempDir(), "Cellar", "demo", "0.1.0", "bin")
		if err := os.MkdirAll(cellarDir, 0o755); err != nil {
			t.Fatalf("mkdir cellar: %v", err)
		}
		exePath := filepath.Join(cellarDir, "demo")
		_ = os.WriteFile(exePath, []byte("v0.1.0"), 0o755)

		cfg := cobracmd.Config{
			Molt: molt.Config{
				AppName:        "demo",
				CurrentVersion: "v0.1.0",
				Source:         fx.src,
				PublicKeys:     []molt.PublicKey{fx.pub},
				ExecutablePath: exePath,
			},
		}

		_, _, err := execRoot(t, cfg, "--yes", "--force")
		if !errors.Is(err, molt.ErrManagedInstall) {
			t.Fatalf("Homebrew --force err = %v, want ErrManagedInstall", err)
		}
	})

	t.Run("go install refused without --force and succeeds with --force --yes", func(t *testing.T) {
		goBin := filepath.Join(t.TempDir(), "gobin")
		_ = os.MkdirAll(goBin, 0o755)
		t.Setenv("GOBIN", goBin)
		exePath := filepath.Join(goBin, "demo")
		_ = os.WriteFile(exePath, []byte("v0.1.0"), 0o755)

		cfg := cobracmd.Config{
			Molt: molt.Config{
				AppName:        "demo",
				CurrentVersion: "v0.1.0",
				Source:         fx.src,
				PublicKeys:     []molt.PublicKey{fx.pub},
				ExecutablePath: exePath,
			},
		}

		if _, _, err := execRoot(t, cfg, "--yes"); !errors.Is(err, molt.ErrManagedInstall) {
			t.Fatalf("go install without --force err = %v, want ErrManagedInstall", err)
		}
		if _, _, err := execRoot(t, cfg, "--yes", "--force"); err != nil {
			t.Fatalf("go install with --force --yes error: %v", err)
		}
	})
}

func TestNoticePrintingAndSuppression(t *testing.T) {
	fx := newTestFixture(t, "v0.2.0")
	cacheDir := t.TempDir()

	// Pre-populate a fresh cache file so Notice prints immediately without spawning network work.
	entry := molt.CacheEntry{
		CheckedAt:     time.Now().UTC(),
		LatestVersion: "v0.2.0",
		ReleaseURL:    "https://example.com/v0.2.0",
	}
	data, _ := json.Marshal(entry)
	if err := os.WriteFile(filepath.Join(cacheDir, "update-check.json"), data, 0o600); err != nil {
		t.Fatalf("write cache: %v", err)
	}

	baseCfg := func() cobracmd.Config {
		return cobracmd.Config{
			Molt: molt.Config{
				AppName:        "demo",
				CurrentVersion: "v0.1.0",
				Source:         fx.src,
				PublicKeys:     []molt.PublicKey{fx.pub},
				CacheDir:       cacheDir,
				IsTerminal:     func() bool { return true },
				Getenv:         func(string) string { return "" },
			},
		}
	}

	t.Run("prints 1 muted line on TTY with cached update", func(t *testing.T) {
		var buf bytes.Buffer
		cobracmd.Notice(&buf, baseCfg())
		got := buf.String()
		if !strings.Contains(got, "Update available: v0.1.0 -> v0.2.0") || strings.Count(got, "\n") != 1 {
			t.Fatalf("unexpected Notice output: %q", got)
		}
	})

	suppressed := []struct {
		name   string
		mutate func(*cobracmd.Config)
	}{
		{"non-TTY", func(c *cobracmd.Config) { c.Molt.IsTerminal = func() bool { return false } }},
		{"CI=true", func(c *cobracmd.Config) {
			c.Molt.Getenv = func(k string) string {
				if k == "CI" {
					return "true"
				}
				return ""
			}
		}},
		{"NO_UPDATE_CHECK=1", func(c *cobracmd.Config) {
			c.Molt.Getenv = func(k string) string {
				if k == "NO_UPDATE_CHECK" {
					return "1"
				}
				return ""
			}
		}},
		{"--json", func(c *cobracmd.Config) { c.JSON = true }},
		{"--quiet", func(c *cobracmd.Config) { c.Quiet = true }},
		{"dev build", func(c *cobracmd.Config) { c.Molt.CurrentVersion = "dev" }},
	}

	for _, tc := range suppressed {
		t.Run("suppressed_"+tc.name, func(t *testing.T) {
			before := fx.hits.Load()
			cfg := baseCfg()
			tc.mutate(&cfg)
			var buf bytes.Buffer
			cobracmd.Notice(&buf, cfg)
			if buf.Len() != 0 {
				t.Fatalf("expected suppressed Notice, got %q", buf.String())
			}
			if fx.hits.Load() != before {
				t.Fatalf("expected 0 HTTP requests when Notice is suppressed")
			}
		})
	}
}
