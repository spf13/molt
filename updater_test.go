package molt

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type releaseFixture struct {
	version        string
	binaryBytes    []byte
	archiveName    string
	archiveBytes   []byte
	checksumsBytes []byte
	checksumsSig   []byte
	signingKeysDoc []byte
	signingKeysSig []byte
	omitSig        bool
	sig404         bool
	includeKeysDoc bool
	pub            ed25519.PublicKey
	priv           ed25519.PrivateKey
	rootPub        ed25519.PublicKey
	rootPriv       ed25519.PrivateKey
	kid            string
}

func buildReleaseFixture(t *testing.T, version string, binaryBytes []byte) *releaseFixture {
	t.Helper()
	pub, priv, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	rootPub, rootPriv, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("root keygen: %v", err)
	}

	tmp := t.TempDir()
	archiveName := fmt.Sprintf("demo_%s_%s_%s.tar.gz", strings.TrimPrefix(version, "v"), runtime.GOOS, runtime.GOARCH)
	archivePath := filepath.Join(tmp, archiveName)
	writeTarGz(t, archivePath, []struct {
		hdr  *tar.Header
		body []byte
	}{
		{
			hdr: &tar.Header{
				Name:     "demo",
				Mode:     0o755,
				Size:     int64(len(binaryBytes)),
				Typeflag: tar.TypeReg,
			},
			body: binaryBytes,
		},
	})
	archiveBytes, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatalf("read archive: %v", err)
	}
	cs := fmt.Sprintf("%s  %s\n", SHA256Bytes(archiveBytes), archiveName)
	sig := signRelease(t, priv, "ci-1", "demo", version, []byte(cs))

	return &releaseFixture{
		version:        version,
		binaryBytes:    binaryBytes,
		archiveName:    archiveName,
		archiveBytes:   archiveBytes,
		checksumsBytes: []byte(cs),
		checksumsSig:   sig,
		pub:            pub,
		priv:           priv,
		rootPub:        rootPub,
		rootPriv:       rootPriv,
		kid:            "ci-1",
	}
}

func (fx *releaseFixture) serveGitHub(t *testing.T) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/acme/demo/releases/latest":
			assets := []map[string]any{
				{"name": fx.archiveName, "browser_download_url": srv.URL + "/dl/" + fx.archiveName},
				{"name": "checksums.txt", "browser_download_url": srv.URL + "/dl/checksums.txt"},
			}
			if !fx.omitSig {
				assets = append(assets, map[string]any{
					"name":                 "checksums.txt.sig",
					"browser_download_url": srv.URL + "/dl/checksums.txt.sig",
				})
			}
			if fx.includeKeysDoc {
				assets = append(assets,
					map[string]any{"name": "signing-keys.json", "browser_download_url": srv.URL + "/dl/signing-keys.json"},
					map[string]any{"name": "signing-keys.json.sig", "browser_download_url": srv.URL + "/dl/signing-keys.json.sig"},
				)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": fx.version,
				"html_url": srv.URL + "/releases/" + fx.version,
				"assets":   assets,
			})
		case "/dl/" + fx.archiveName:
			_, _ = w.Write(fx.archiveBytes)
		case "/dl/checksums.txt":
			_, _ = w.Write(fx.checksumsBytes)
		case "/dl/checksums.txt.sig":
			if fx.sig404 {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(fx.checksumsSig)
		case "/dl/signing-keys.json":
			_, _ = w.Write(fx.signingKeysDoc)
		case "/dl/signing-keys.json.sig":
			_, _ = w.Write(fx.signingKeysSig)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func writeFakeBinary(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "demo")
	if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}
	return p
}

func TestNewRequiresKeysUnlessExplicitlyInsecure(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	src, _ := NewManifestSource(ManifestConfig{URL: srv.URL + "/m.json", HTTPClient: srv.Client()})

	if _, err := New(Config{Source: src}); !errors.Is(err, ErrNoPublicKeys) {
		t.Fatalf("New() without keys err = %v, want ErrNoPublicKeys", err)
	}
	if _, err := New(Config{Source: src, InsecureSkipVerifySignature: true}); err != nil {
		t.Fatalf("New(InsecureSkipVerifySignature=true) err = %v", err)
	}
}

func TestEndToEndApplyAndSecurityGuards(t *testing.T) {
	newBin := []byte("#!/bin/sh\necho demo-v0.2.0\n")

	t.Run("end-to-end verified self-replace with lock", func(t *testing.T) {
		fx := buildReleaseFixture(t, "v0.2.0", newBin)
		srv := fx.serveGitHub(t)
		src, err := NewGitHubSource(GitHubConfig{
			Owner: "acme", Repo: "demo", BaseURL: srv.URL, HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatalf("NewGitHubSource: %v", err)
		}

		exePath := writeFakeBinary(t, "#!/bin/sh\necho demo-v0.1.0\n")
		lockPath := filepath.Join(t.TempDir(), "update.lock")

		u, err := New(Config{
			AppName:        "demo",
			CurrentVersion: "v0.1.0",
			Source:         src,
			PublicKeys:     []PublicKey{{KID: fx.kid, Key: fx.pub}},
			ExecutablePath: exePath,
			LockPath:       lockPath,
			detectFn:       func(string) ManagerInfo { return ManagerInfo{Kind: ManagerNone} },
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		res, err := u.Apply(t.Context())
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if !res.SignatureVerified || res.SigningKeyID != "ci-1" {
			t.Fatalf("unexpected verification result: %+v", res)
		}
		if res.NewVersion.String() != "v0.2.0" {
			t.Fatalf("NewVersion = %s, want v0.2.0", res.NewVersion)
		}

		gotBytes, err := os.ReadFile(exePath)
		if err != nil {
			t.Fatalf("read replaced binary: %v", err)
		}
		if !bytes.Equal(gotBytes, newBin) {
			t.Fatalf("binary bytes = %q, want %q", gotBytes, newBin)
		}
		info, err := os.Stat(exePath)
		if err != nil {
			t.Fatalf("stat replaced binary: %v", err)
		}
		// Windows has no Unix mode bits; it reports the file's own read-only flag only.
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o755 {
			t.Fatalf("mode = %o, want 0755", info.Mode().Perm())
		}
	})

	t.Run("missing signature fails closed (never falls back to checksum-only)", func(t *testing.T) {
		fx := buildReleaseFixture(t, "v0.2.0", newBin)
		fx.omitSig = true
		srv := fx.serveGitHub(t)
		src, _ := NewGitHubSource(GitHubConfig{Owner: "acme", Repo: "demo", BaseURL: srv.URL, HTTPClient: srv.Client()})
		exePath := writeFakeBinary(t, "v0.1.0")

		u, _ := New(Config{
			AppName: "demo", CurrentVersion: "v0.1.0", Source: src,
			PublicKeys: []PublicKey{{KID: fx.kid, Key: fx.pub}}, ExecutablePath: exePath,
			detectFn: func(string) ManagerInfo { return ManagerInfo{Kind: ManagerNone} },
		})
		if _, err := u.Apply(t.Context()); !errors.Is(err, ErrSignatureMissing) {
			t.Fatalf("got err=%v, want ErrSignatureMissing", err)
		}
	})

	t.Run("404 signature fails closed with ErrSignatureMissing", func(t *testing.T) {
		fx := buildReleaseFixture(t, "v0.2.0", newBin)
		fx.sig404 = true
		srv := fx.serveGitHub(t)
		src, _ := NewGitHubSource(GitHubConfig{Owner: "acme", Repo: "demo", BaseURL: srv.URL, HTTPClient: srv.Client()})
		exePath := writeFakeBinary(t, "v0.1.0")

		u, _ := New(Config{
			AppName: "demo", CurrentVersion: "v0.1.0", Source: src,
			PublicKeys: []PublicKey{{KID: fx.kid, Key: fx.pub}}, ExecutablePath: exePath,
			detectFn: func(string) ManagerInfo { return ManagerInfo{Kind: ManagerNone} },
		})
		if _, err := u.Apply(t.Context()); !errors.Is(err, ErrSignatureMissing) {
			t.Fatalf("got err=%v, want ErrSignatureMissing", err)
		}
	})

	t.Run("1-byte tampered artifact fails with ErrChecksumMismatch", func(t *testing.T) {
		fx := buildReleaseFixture(t, "v0.2.0", newBin)
		fx.archiveBytes = append([]byte(nil), fx.archiveBytes...)
		fx.archiveBytes[len(fx.archiveBytes)-1] ^= 0x01
		srv := fx.serveGitHub(t)
		src, _ := NewGitHubSource(GitHubConfig{Owner: "acme", Repo: "demo", BaseURL: srv.URL, HTTPClient: srv.Client()})
		exePath := writeFakeBinary(t, "v0.1.0")

		u, _ := New(Config{
			AppName: "demo", CurrentVersion: "v0.1.0", Source: src,
			PublicKeys: []PublicKey{{KID: fx.kid, Key: fx.pub}}, ExecutablePath: exePath,
			detectFn: func(string) ManagerInfo { return ManagerInfo{Kind: ManagerNone} },
		})
		if _, err := u.Apply(t.Context()); !errors.Is(err, ErrChecksumMismatch) {
			t.Fatalf("got err=%v, want ErrChecksumMismatch", err)
		}
	})

	t.Run("1-byte tampered checksums.txt fails with ErrSignatureInvalid", func(t *testing.T) {
		fx := buildReleaseFixture(t, "v0.2.0", newBin)
		fx.checksumsBytes = append([]byte(nil), fx.checksumsBytes...)
		fx.checksumsBytes[0] ^= 0x01
		srv := fx.serveGitHub(t)
		src, _ := NewGitHubSource(GitHubConfig{Owner: "acme", Repo: "demo", BaseURL: srv.URL, HTTPClient: srv.Client()})
		exePath := writeFakeBinary(t, "v0.1.0")

		u, _ := New(Config{
			AppName: "demo", CurrentVersion: "v0.1.0", Source: src,
			PublicKeys: []PublicKey{{KID: fx.kid, Key: fx.pub}}, ExecutablePath: exePath,
			detectFn: func(string) ManagerInfo { return ManagerInfo{Kind: ManagerNone} },
		})
		if _, err := u.Apply(t.Context()); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("got err=%v, want ErrSignatureInvalid", err)
		}
	})

	t.Run("tier 2 offline-root key rotation succeeds, expired and revoked fail", func(t *testing.T) {
		fx := buildReleaseFixture(t, "v0.2.0", newBin)
		now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

		keysDoc := SigningKeysDoc{
			Version: 2,
			Keys: []SigningKeyEntry{
				{
					KID:       fx.kid,
					Pub:       EncodePublicKeyBase64(fx.pub),
					NotBefore: now.Add(-time.Hour).Format(time.RFC3339),
					NotAfter:  now.Add(time.Hour).Format(time.RFC3339),
				},
			},
		}
		fx.signingKeysDoc, _ = json.Marshal(keysDoc)
		fx.signingKeysSig, _ = SignSigningKeys(fx.rootPriv, "root-1", "demo", fx.signingKeysDoc)
		fx.includeKeysDoc = true

		srv := fx.serveGitHub(t)
		src, _ := NewGitHubSource(GitHubConfig{Owner: "acme", Repo: "demo", BaseURL: srv.URL, HTTPClient: srv.Client()})

		// Valid window succeeds with ONLY RootKeys configured.
		exePath := writeFakeBinary(t, "v0.1.0")
		u, err := New(Config{
			AppName: "demo", CurrentVersion: "v0.1.0", Source: src,
			RootKeys: []PublicKey{{KID: "root-1", Key: fx.rootPub}}, ExecutablePath: exePath,
			Now:      func() time.Time { return now },
			detectFn: func(string) ManagerInfo { return ManagerInfo{Kind: ManagerNone} },
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if _, err := u.Apply(t.Context()); err != nil {
			t.Fatalf("Tier 2 Apply: %v", err)
		}

		// Expired clock fails with ErrKeyExpired.
		exePath2 := writeFakeBinary(t, "v0.1.0")
		uExp, _ := New(Config{
			AppName: "demo", CurrentVersion: "v0.1.0", Source: src,
			RootKeys: []PublicKey{{KID: "root-1", Key: fx.rootPub}}, ExecutablePath: exePath2,
			Now:      func() time.Time { return now.Add(2 * time.Hour) },
			detectFn: func(string) ManagerInfo { return ManagerInfo{Kind: ManagerNone} },
		})
		if _, err := uExp.Apply(t.Context()); !errors.Is(err, ErrKeyExpired) {
			t.Fatalf("expired key err = %v, want ErrKeyExpired", err)
		}

		// Revoked KID fails with ErrKeyRevoked.
		keysDoc.RevokedKIDs = []string{fx.kid}
		fx.signingKeysDoc, _ = json.Marshal(keysDoc)
		fx.signingKeysSig, _ = SignSigningKeys(fx.rootPriv, "root-1", "demo", fx.signingKeysDoc)
		exePath3 := writeFakeBinary(t, "v0.1.0")
		uRev, _ := New(Config{
			AppName: "demo", CurrentVersion: "v0.1.0", Source: src,
			RootKeys: []PublicKey{{KID: "root-1", Key: fx.rootPub}}, ExecutablePath: exePath3,
			Now:      func() time.Time { return now },
			detectFn: func(string) ManagerInfo { return ManagerInfo{Kind: ManagerNone} },
		})
		if _, err := uRev.Apply(t.Context()); !errors.Is(err, ErrKeyRevoked) {
			t.Fatalf("revoked key err = %v, want ErrKeyRevoked", err)
		}
	})

	t.Run("anti-downgrade refused by default and allowed with AllowDowngrade", func(t *testing.T) {
		fx := buildReleaseFixture(t, "v0.1.0", newBin)
		srv := fx.serveGitHub(t)
		src, _ := NewGitHubSource(GitHubConfig{Owner: "acme", Repo: "demo", BaseURL: srv.URL, HTTPClient: srv.Client()})
		exePath := writeFakeBinary(t, "v0.2.0")

		u, _ := New(Config{
			AppName: "demo", CurrentVersion: "v0.2.0", Source: src,
			PublicKeys: []PublicKey{{KID: fx.kid, Key: fx.pub}}, ExecutablePath: exePath,
			detectFn: func(string) ManagerInfo { return ManagerInfo{Kind: ManagerNone} },
		})
		if _, err := u.Apply(t.Context()); !errors.Is(err, ErrDowngrade) {
			t.Fatalf("downgrade err = %v, want ErrDowngrade", err)
		}

		uAllow, _ := New(Config{
			AppName: "demo", CurrentVersion: "v0.2.0", Source: src,
			PublicKeys: []PublicKey{{KID: fx.kid, Key: fx.pub}}, ExecutablePath: exePath,
			AllowDowngrade: true,
			detectFn:       func(string) ManagerInfo { return ManagerInfo{Kind: ManagerNone} },
		})
		if _, err := uAllow.Apply(t.Context()); err != nil {
			t.Fatalf("AllowDowngrade Apply: %v", err)
		}
	})

	t.Run("MaxDownloadBytes exceeded fails before verification", func(t *testing.T) {
		fx := buildReleaseFixture(t, "v0.2.0", bytes.Repeat([]byte("X"), 4096))
		srv := fx.serveGitHub(t)
		src, _ := NewGitHubSource(GitHubConfig{Owner: "acme", Repo: "demo", BaseURL: srv.URL, HTTPClient: srv.Client()})
		exePath := writeFakeBinary(t, "v0.1.0")

		u, _ := New(Config{
			AppName: "demo", CurrentVersion: "v0.1.0", Source: src,
			PublicKeys: []PublicKey{{KID: fx.kid, Key: fx.pub}}, ExecutablePath: exePath,
			MaxDownloadBytes: 64,
			detectFn:         func(string) ManagerInfo { return ManagerInfo{Kind: ManagerNone} },
		})
		if _, err := u.Apply(t.Context()); !errors.Is(err, ErrDownloadTooLarge) {
			t.Fatalf("got err=%v, want ErrDownloadTooLarge", err)
		}
	})

	t.Run("ManifestSource signed manifest.json.sig end-to-end", func(t *testing.T) {
		fx := buildReleaseFixture(t, "v0.2.0", newBin)
		var srv *httptest.Server
		var manifestBytes, manifestSig []byte
		srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/manifest.json":
				_, _ = w.Write(manifestBytes)
			case "/manifest.json.sig":
				_, _ = w.Write(manifestSig)
			case "/dl/" + fx.archiveName:
				_, _ = w.Write(fx.archiveBytes)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		doc := Manifest{
			Version: "v0.2.0",
			Assets: []Asset{
				{
					Name:   fx.archiveName,
					URL:    srv.URL + "/dl/" + fx.archiveName,
					SHA256: SHA256Bytes(fx.archiveBytes),
				},
			},
		}
		manifestBytes, _ = json.Marshal(doc)
		manifestSig, _ = Sign(fx.priv, fx.kid, "demo", MustParseVersion("v0.2.0"), manifestBytes)

		src, err := NewManifestSource(ManifestConfig{
			URL:        srv.URL + "/manifest.json",
			HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatalf("NewManifestSource: %v", err)
		}
		exePath := writeFakeBinary(t, "v0.1.0")
		u, err := New(Config{
			AppName: "demo", CurrentVersion: "v0.1.0", Source: src,
			PublicKeys: []PublicKey{{KID: fx.kid, Key: fx.pub}}, ExecutablePath: exePath,
			detectFn: func(string) ManagerInfo { return ManagerInfo{Kind: ManagerNone} },
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		res, err := u.Apply(t.Context())
		if err != nil {
			t.Fatalf("Manifest Apply: %v", err)
		}
		if !res.SignatureVerified || res.NewVersion.String() != "v0.2.0" {
			t.Fatalf("unexpected apply result: %+v", res)
		}
	})
}

func TestBinarySwapRollbackAndCleanupAndLock(t *testing.T) {
	t.Run("unix sibling rename failure leaves original intact and removes temp", func(t *testing.T) {
		dir := t.TempDir()
		dst := filepath.Join(dir, "demo")
		staged := filepath.Join(dir, "staged")
		_ = os.WriteFile(dst, []byte("original-v1"), 0o755)
		_ = os.WriteFile(staged, []byte("new-v2"), 0o755)

		applier := &BinaryApplier{
			renameFn: func(oldpath, newpath string) error {
				return errors.New("simulated rename failure")
			},
		}
		err := applier.Apply(t.Context(), StagedUpdate{
			FilePath: staged,
			Target:   Target{ExecutablePath: dst, ResolvedPath: dst},
		})
		if err == nil {
			t.Fatalf("expected error on simulated rename failure")
		}
		got, _ := os.ReadFile(dst)
		if string(got) != "original-v1" {
			t.Fatalf("original binary corrupted: %q", got)
		}
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".molt-") {
				t.Fatalf("leaked temp file: %s", e.Name())
			}
		}
	})

	t.Run("windows two-step swap rolls back on second rename failure", func(t *testing.T) {
		dir := t.TempDir()
		dst := filepath.Join(dir, "demo.exe")
		staged := filepath.Join(dir, "staged.exe")
		_ = os.WriteFile(dst, []byte("original-v1"), 0o755)
		_ = os.WriteFile(staged, []byte("new-v2"), 0o755)

		calls := 0
		err := swapWithBackup(dst, staged, func(oldpath, newpath string) error {
			calls++
			if calls == 2 {
				return errors.New("simulated second rename failure")
			}
			return os.Rename(oldpath, newpath)
		})
		if err == nil {
			t.Fatalf("expected error when second rename fails")
		}
		if calls != 3 {
			t.Fatalf("expected 3 rename calls (backup, fail, rollback), got %d", calls)
		}
		got, err := os.ReadFile(dst)
		if err != nil {
			t.Fatalf("original binary missing after rollback: %v", err)
		}
		if string(got) != "original-v1" {
			t.Fatalf("rolled-back binary = %q, want original-v1", got)
		}
	})

	t.Run("CleanupOld removes stale .old.<pid> backups while leaving .new.* and unrelated .old.* files untouched", func(t *testing.T) {
		dir := t.TempDir()
		exe := filepath.Join(dir, "demo.exe")
		stale1 := exe + ".old.123"
		stale2 := exe + ".old.456"
		activeStaging := exe + ".new.789"
		userDotOld := exe + ".old.config"
		userBackup := exe + ".old.2025-06-01"
		keep := filepath.Join(dir, "other.txt")
		for _, p := range []string{exe, stale1, stale2, activeStaging, userDotOld, userBackup, keep} {
			_ = os.WriteFile(p, []byte("x"), 0o644)
		}
		if err := CleanupOld(exe); err != nil {
			t.Fatalf("CleanupOld: %v", err)
		}
		for _, gone := range []string{stale1, stale2} {
			if _, err := os.Stat(gone); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected %s to be deleted", gone)
			}
		}
		for _, present := range []string{exe, activeStaging, userDotOld, userBackup, keep} {
			if _, err := os.Stat(present); err != nil {
				t.Fatalf("expected %s to remain untouched: %v", present, err)
			}
		}
	})

	t.Run("cross-process Lock rejects concurrent acquisition with ErrLocked", func(t *testing.T) {
		lockPath := filepath.Join(t.TempDir(), "molt.lock")
		unlock1, err := Lock(lockPath)
		if err != nil {
			t.Fatalf("first Lock: %v", err)
		}
		defer func() { _ = unlock1() }()

		if _, err := Lock(lockPath); !errors.Is(err, ErrLocked) {
			t.Fatalf("second Lock err = %v, want ErrLocked", err)
		}
		if err := unlock1(); err != nil {
			t.Fatalf("unlock1: %v", err)
		}
		unlock2, err := Lock(lockPath)
		if err != nil {
			t.Fatalf("re-acquire Lock after unlock: %v", err)
		}
		_ = unlock2()
	})
}

func TestCheckPropagatesResolveTargetError(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("source must not be queried when resolveTarget fails")
	}))
	defer srv.Close()

	src, err := NewManifestSource(ManifestConfig{URL: srv.URL + "/manifest.json", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatalf("NewManifestSource: %v", err)
	}
	wantErr := errors.New("simulated os.Executable failure")
	u, err := New(Config{
		AppName:                     "demo",
		CurrentVersion:              "v0.1.0",
		Source:                      src,
		InsecureSkipVerifySignature: true,
		executableFn:                func() (string, error) { return "", wantErr },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := u.Check(t.Context()); !errors.Is(err, wantErr) {
		t.Fatalf("Check err = %v, want %v", err, wantErr)
	}
}
