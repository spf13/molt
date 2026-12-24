package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/spf13/molt"
)

func TestMoltsignCLIRoundTripAndUpdaterApply(t *testing.T) {
	tmp := t.TempDir()
	privFile := filepath.Join(tmp, "release.key")
	pubFile := filepath.Join(tmp, "release.pub")

	// 1. keygen
	var out, errBuf bytes.Buffer
	code := run([]string{"keygen", "--kid", "release-2026", "--out-priv", privFile, "--out-pub", pubFile}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("keygen failed (code=%d): %s", code, errBuf.String())
	}
	privInfo, err := os.Stat(privFile)
	if err != nil {
		t.Fatalf("stat privFile: %v", err)
	}
	// Windows has no Unix mode bits; it reports the file's own read-only flag only.
	if runtime.GOOS != "windows" && privInfo.Mode().Perm() != 0o600 {
		t.Fatalf("privFile mode = %o, want 0600", privInfo.Mode().Perm())
	}

	// 2. Build a real tiny executable archive + checksums.txt
	newBin := []byte("#!/bin/sh\necho signed-by-moltsign-v0.2.0\n")
	archiveName := fmt.Sprintf("tool_0.2.0_%s_%s.tar.gz", runtime.GOOS, runtime.GOARCH)
	archivePath := filepath.Join(tmp, archiveName)
	writeTestTarGz(t, archivePath, "tool", newBin)
	archiveBytes, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatalf("read archive: %v", err)
	}

	checksumsPath := filepath.Join(tmp, "checksums.txt")
	checksumsContent := fmt.Sprintf("%s  %s\n", molt.SHA256Bytes(archiveBytes), archiveName)
	if err := os.WriteFile(checksumsPath, []byte(checksumsContent), 0o644); err != nil {
		t.Fatalf("write checksums: %v", err)
	}

	// 3. sign via file
	out.Reset()
	errBuf.Reset()
	code = run([]string{"sign", "--key", privFile, "--kid", "release-2026", "--app", "tool", "--version", "0.2.0", checksumsPath}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("sign failed (code=%d): %s", code, errBuf.String())
	}

	// 4. verify succeeds
	out.Reset()
	errBuf.Reset()
	code = run([]string{"verify", "--pub", pubFile, "--sig", checksumsPath + ".sig", "--app", "tool", "--version", "v0.2.0", checksumsPath}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("verify failed (code=%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Verified") {
		t.Fatalf("unexpected verify output: %q", out.String())
	}

	// 5. sign via environment variable
	privPEM, _ := os.ReadFile(privFile)
	t.Setenv("MOLT_TEST_SIGNING_KEY", string(privPEM))
	envSig := filepath.Join(tmp, "env.sig")
	out.Reset()
	errBuf.Reset()
	code = run([]string{"sign", "--key", "env:MOLT_TEST_SIGNING_KEY", "--kid", "release-2026", "--app", "tool", "--version", "0.2.0", "--out", envSig, checksumsPath}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("sign via env failed (code=%d): %s", code, errBuf.String())
	}

	// 6. sign-keys validates and signs signing-keys.json
	rootPrivFile := filepath.Join(tmp, "root.key")
	rootPubFile := filepath.Join(tmp, "root.pub")
	if c := run([]string{"keygen", "--kid", "root-1", "--out-priv", rootPrivFile, "--out-pub", rootPubFile}, &out, &errBuf); c != 0 {
		t.Fatalf("root keygen failed: %s", errBuf.String())
	}
	pubPEM, _ := os.ReadFile(pubFile)
	pk, err := molt.ParsePublicKey("release-2026", string(pubPEM))
	if err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}
	now := time.Now().UTC()
	keysDoc := molt.SigningKeysDoc{
		Version: 2,
		Keys: []molt.SigningKeyEntry{
			{
				KID:       "release-2026",
				Pub:       molt.EncodePublicKeyBase64(pk.Key),
				NotBefore: now.Add(-time.Hour).Format(time.RFC3339),
				NotAfter:  now.Add(24 * time.Hour).Format(time.RFC3339),
			},
		},
	}
	keysDocPath := filepath.Join(tmp, "signing-keys.json")
	keysDocBytes, _ := json.Marshal(keysDoc)
	_ = os.WriteFile(keysDocPath, keysDocBytes, 0o644)

	out.Reset()
	errBuf.Reset()
	code = run([]string{"sign-keys", "--root-key", rootPrivFile, "--root-kid", "root-1", "--app", "tool", keysDocPath}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("sign-keys failed (code=%d): %s", code, errBuf.String())
	}

	// 7. Full end-to-end Updater.Apply verifying moltsign-produced .sig + root-signed signing-keys.json.sig
	sigBytes, _ := os.ReadFile(checksumsPath + ".sig")
	keysSigBytes, _ := os.ReadFile(keysDocPath + ".sig")

	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/acme/tool/releases/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v0.2.0",
				"assets": []map[string]any{
					{"name": archiveName, "browser_download_url": srv.URL + "/dl/" + archiveName},
					{"name": "checksums.txt", "browser_download_url": srv.URL + "/dl/checksums.txt"},
					{"name": "checksums.txt.sig", "browser_download_url": srv.URL + "/dl/checksums.txt.sig"},
					{"name": "signing-keys.json", "browser_download_url": srv.URL + "/dl/signing-keys.json"},
					{"name": "signing-keys.json.sig", "browser_download_url": srv.URL + "/dl/signing-keys.json.sig"},
				},
			})
		case "/dl/" + archiveName:
			_, _ = w.Write(archiveBytes)
		case "/dl/checksums.txt":
			_, _ = w.Write([]byte(checksumsContent))
		case "/dl/checksums.txt.sig":
			_, _ = w.Write(sigBytes)
		case "/dl/signing-keys.json":
			_, _ = w.Write(keysDocBytes)
		case "/dl/signing-keys.json.sig":
			_, _ = w.Write(keysSigBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	rootPubPEM, _ := os.ReadFile(rootPubFile)
	rootPK, err := molt.ParsePublicKey("root-1", string(rootPubPEM))
	if err != nil {
		t.Fatalf("ParsePublicKey(root): %v", err)
	}

	exePath := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(exePath, []byte("old-v0.1.0"), 0o755); err != nil {
		t.Fatalf("write exe: %v", err)
	}

	src, err := molt.NewGitHubSource(molt.GitHubConfig{
		Owner:      "acme",
		Repo:       "tool",
		BaseURL:    srv.URL,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewGitHubSource: %v", err)
	}

	u, err := molt.New(molt.Config{
		AppName:        "tool",
		CurrentVersion: "v0.1.0",
		Source:         src,
		RootKeys:       []molt.PublicKey{rootPK},
		ExecutablePath: exePath,
	})
	if err != nil {
		t.Fatalf("molt.New: %v", err)
	}

	res, err := u.Apply(t.Context())
	if err != nil {
		t.Fatalf("Updater.Apply with moltsign artifacts: %v", err)
	}
	if !res.SignatureVerified || res.SigningKeyID != "release-2026" {
		t.Fatalf("unexpected ApplyResult: %+v", res)
	}
	replaced, _ := os.ReadFile(exePath)
	if !bytes.Equal(replaced, newBin) {
		t.Fatalf("replaced binary = %q, want %q", replaced, newBin)
	}
}

func writeTestTarGz(t *testing.T, dstPath, binName string, body []byte) {
	t.Helper()
	f, err := os.Create(dstPath)
	if err != nil {
		t.Fatalf("create tar.gz: %v", err)
	}
	defer func() { _ = f.Close() }()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{
		Name:     binName,
		Mode:     0o755,
		Size:     int64(len(body)),
		Typeflag: tar.TypeReg,
	}); err != nil {
		t.Fatalf("write tar header: %v", err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatalf("write tar body: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
}
