//go:build darwin

package molt

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestAppBundleApplier_RealCodesignTeamIDRequirement runs the real macOS
// codesign binary against an ad-hoc signed app bundle. It proves the TeamID
// requirement argument is parsed as requirement text (leading "=", not treated
// as a file path) and that wrong-team, empty-team, and ad-hoc bundles fail
// closed with ErrCodeSignInvalid.
func TestAppBundleApplier_RealCodesignTeamIDRequirement(t *testing.T) {
	tmp := t.TempDir()
	appPath := filepath.Join(tmp, "MyApp.app")
	binDir := filepath.Join(appPath, "Contents", "MacOS")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", binDir, err)
	}
	trueBytes, err := os.ReadFile("/usr/bin/true")
	if err != nil {
		t.Fatalf("read /usr/bin/true: %v", err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "MyApp"), trueBytes, 0o755); err != nil {
		t.Fatalf("write app binary: %v", err)
	}
	infoPlist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>MyApp</string>
<key>CFBundleIdentifier</key><string>com.example.molt-test</string>
<key>CFBundleName</key><string>MyApp</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
</dict></plist>`
	if err := os.WriteFile(filepath.Join(appPath, "Contents", "Info.plist"), []byte(infoPlist), 0o644); err != nil {
		t.Fatalf("write Info.plist: %v", err)
	}
	if out, err := exec.Command("codesign", "--force", "--sign", "-", appPath).CombinedOutput(); err != nil {
		t.Fatalf("ad-hoc sign %s: %v (%s)", appPath, err, out)
	}

	// Valid-shaped TeamID against the ad-hoc bundle: strict verify succeeds,
	// the requirement must parse, and codesign refuses on TeamID mismatch.
	a := &AppBundleApplier{TeamID: "ABCDE12345", SkipGatekeeperAssess: true}
	err = a.verifyCodeSign(t.Context(), appPath)
	if !errors.Is(err, ErrCodeSignInvalid) {
		t.Fatalf("verifyCodeSign(ad-hoc, TeamID ABCDE12345) err = %v, want ErrCodeSignInvalid", err)
	}
	if !strings.Contains(err.Error(), "TeamID ABCDE12345 verification failed") {
		t.Fatalf("verifyCodeSign did not reach TeamID requirement check: %v", err)
	}
	for _, parseErr := range []string{"No such file or directory", "invalid requirement specification"} {
		if strings.Contains(err.Error(), parseErr) {
			t.Fatalf("codesign did not parse requirement (%q): %v", parseErr, err)
		}
	}

	// Wrong TeamID is refused the same way.
	wrong := &AppBundleApplier{TeamID: "ZZZZZ99999", SkipGatekeeperAssess: true}
	if err := wrong.verifyCodeSign(t.Context(), appPath); !errors.Is(err, ErrCodeSignInvalid) {
		t.Fatalf("verifyCodeSign(ad-hoc, wrong TeamID) err = %v, want ErrCodeSignInvalid", err)
	}

	// Empty TeamID is refused before codesign runs.
	empty := &AppBundleApplier{TeamID: "", SkipGatekeeperAssess: true}
	if err := empty.CanApply(t.Context(), Target{ExecutablePath: appPath}); !errors.Is(err, ErrCodeSignInvalid) {
		t.Fatalf("CanApply(empty TeamID) err = %v, want ErrCodeSignInvalid", err)
	}
}
