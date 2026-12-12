package molt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func writeFakeMSI(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("fake-msi-payload"), 0o644); err != nil {
		t.Fatalf("write fake msi: %v", err)
	}
	return p
}

func TestMSIApplier_AuthenticodeFailClosed(t *testing.T) {
	const (
		validSHA1   = "0123456789ABCDEF0123456789ABCDEF01234567"
		validSHA256 = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
	)

	t.Run("missing ExpectedThumbprint and ExpectedPublisher fails closed", func(t *testing.T) {
		msiPath := writeFakeMSI(t, t.TempDir(), "MyApp-0.2.0.msi")
		a := &MSIApplier{
			TempDir: t.TempDir(),
			verifyRunner: func(context.Context, string, ...string) ([]byte, error) {
				t.Fatal("verifyRunner must not run when expected signer is unconfigured")
				return nil, nil
			},
			detachRunner: func(context.Context, string, string, ...string) error {
				t.Fatal("detachRunner must not run when expected signer is unconfigured")
				return nil
			},
		}
		if err := a.CanApply(t.Context(), Target{}); !errors.Is(err, ErrAuthenticodeInvalid) {
			t.Fatalf("CanApply err = %v, want ErrAuthenticodeInvalid", err)
		}
		if err := a.Apply(t.Context(), StagedUpdate{FilePath: msiPath}); !errors.Is(err, ErrAuthenticodeInvalid) {
			t.Fatalf("Apply err = %v, want ErrAuthenticodeInvalid", err)
		}
	})

	cases := []struct {
		name     string
		applier  func(tempDir string) *MSIApplier
		psOutput string
		psErr    error
	}{
		{
			name: "unsigned MSI status NotSigned rejected",
			applier: func(tempDir string) *MSIApplier {
				return &MSIApplier{ExpectedThumbprint: validSHA1, TempDir: tempDir}
			},
			psOutput: `{"Status":"NotSigned","StatusMessage":"The file is not digitally signed","Thumbprint":"","Subject":""}`,
		},
		{
			name: "tampered MSI status HashMismatch rejected",
			applier: func(tempDir string) *MSIApplier {
				return &MSIApplier{ExpectedThumbprint: validSHA1, TempDir: tempDir}
			},
			psOutput: `{"Status":"HashMismatch","Thumbprint":"` + validSHA1 + `","Subject":"CN=Acme Corp, C=US"}`,
		},
		{
			name: "wrong SHA-1 thumbprint rejected",
			applier: func(tempDir string) *MSIApplier {
				return &MSIApplier{ExpectedThumbprint: validSHA1, TempDir: tempDir}
			},
			psOutput: `{"Status":"Valid","Thumbprint":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","Subject":"CN=Acme Corp, C=US"}`,
		},
		{
			name: "wrong SHA-256 thumbprint rejected",
			applier: func(tempDir string) *MSIApplier {
				return &MSIApplier{ExpectedThumbprint: validSHA256, TempDir: tempDir}
			},
			psOutput: `{"Status":"Valid","Thumbprint":"` + validSHA1 + `","ThumbprintSHA256":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB","Subject":"CN=Acme Corp, C=US"}`,
		},
		{
			name: "wrong publisher CN rejected",
			applier: func(tempDir string) *MSIApplier {
				return &MSIApplier{ExpectedPublisher: "Acme Corp", TempDir: tempDir}
			},
			psOutput: `{"Status":"Valid","Thumbprint":"` + validSHA1 + `","Subject":"CN=Evil Corp, O=Evil Corp, C=US"}`,
		},
		{
			name: "spoofed OU matching expected CN rejected",
			applier: func(tempDir string) *MSIApplier {
				return &MSIApplier{ExpectedPublisher: "Acme Corp", TempDir: tempDir}
			},
			psOutput: `{"Status":"Valid","Thumbprint":"` + validSHA1 + `","Subject":"CN=Evil Corp, OU=Acme Corp, C=US"}`,
		},
		{
			name: "powershell execution error rejected",
			applier: func(tempDir string) *MSIApplier {
				return &MSIApplier{ExpectedPublisher: "Acme Corp", TempDir: tempDir}
			},
			psErr: errors.New("powershell failed"),
		},
		{
			name: "malformed JSON output rejected",
			applier: func(tempDir string) *MSIApplier {
				return &MSIApplier{ExpectedPublisher: "Acme Corp", TempDir: tempDir}
			},
			psOutput: "not-json",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srcDir := t.TempDir()
			tempDir := t.TempDir()
			msiPath := writeFakeMSI(t, srcDir, "MyApp-0.2.0.msi")

			a := tc.applier(tempDir)
			a.verifyRunner = func(context.Context, string, ...string) ([]byte, error) {
				return []byte(tc.psOutput), tc.psErr
			}
			a.detachRunner = func(context.Context, string, string, ...string) error {
				t.Fatal("detachRunner must NEVER be invoked when Authenticode verification fails")
				return nil
			}

			err := a.Apply(t.Context(), StagedUpdate{FilePath: msiPath})
			if !errors.Is(err, ErrAuthenticodeInvalid) {
				t.Fatalf("Apply err = %v, want ErrAuthenticodeInvalid", err)
			}

			// Verify helper temp dir was cleaned up on failure.
			entries, _ := os.ReadDir(tempDir)
			if len(entries) != 0 {
				t.Fatalf("expected temp dir cleaned up on Authenticode failure, found %d entries", len(entries))
			}
		})
	}
}

func TestMSIApplier_BusyCheckAndLock(t *testing.T) {
	t.Run("BusyCheck blocks execution cleanly with ErrBusy", func(t *testing.T) {
		msiPath := writeFakeMSI(t, t.TempDir(), "MyApp-0.2.0.msi")
		a := &MSIApplier{
			ExpectedPublisher: "Acme Corp",
			TempDir:           t.TempDir(),
			BusyCheck: func(context.Context) error {
				return errors.New("background sync active")
			},
			verifyRunner: func(context.Context, string, ...string) ([]byte, error) {
				t.Fatal("verifyRunner must not run when BusyCheck returns busy")
				return nil, nil
			},
			detachRunner: func(context.Context, string, string, ...string) error {
				t.Fatal("detachRunner must not run when BusyCheck returns busy")
				return nil
			},
		}

		err := a.Apply(t.Context(), StagedUpdate{FilePath: msiPath})
		if !errors.Is(err, ErrBusy) {
			t.Fatalf("Apply err = %v, want ErrBusy", err)
		}
	})

	t.Run("shared LockPath rejects concurrent update with ErrLocked", func(t *testing.T) {
		msiPath := writeFakeMSI(t, t.TempDir(), "MyApp-0.2.0.msi")
		lockPath := filepath.Join(t.TempDir(), "msi.lock")
		unlock, err := Lock(lockPath)
		if err != nil {
			t.Fatalf("Lock: %v", err)
		}
		defer func() { _ = unlock() }()

		a := &MSIApplier{
			ExpectedPublisher: "Acme Corp",
			LockPath:          lockPath,
			TempDir:           t.TempDir(),
			verifyRunner:      func(context.Context, string, ...string) ([]byte, error) { return nil, nil },
			detachRunner:      func(context.Context, string, string, ...string) error { return nil },
		}
		if err := a.Apply(t.Context(), StagedUpdate{FilePath: msiPath}); !errors.Is(err, ErrLocked) {
			t.Fatalf("Apply with held lock err = %v, want ErrLocked", err)
		}
	})
}

func TestMSIApplier_DetachedHelperGenerationAndPathValidation(t *testing.T) {
	const validSHA256 = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"

	t.Run("happy path verifies Authenticode and generates safe detached helper script", func(t *testing.T) {
		srcDir := t.TempDir()
		tempDir := t.TempDir()
		msiPath := writeFakeMSI(t, srcDir, "MyApp_0.2.0_windows_amd64.msi")
		relaunchExe := `C:\Users\Alice\AppData\Local\Programs\MyApp\MyApp.exe`

		var verifyName string
		var verifyArgs []string
		var detachDir, detachName string
		var detachArgs []string
		var scriptContents string

		a := &MSIApplier{
			ExpectedThumbprint: validSHA256,
			ExpectedPublisher:  "Acme, Inc.",
			LockPath:           filepath.Join(tempDir, "shared.lock"),
			WaitPIDs:           []int{4321, 9876},
			IncludeCurrentPID:  true,
			WaitTimeout:        45 * time.Second,
			RelaunchExe:        relaunchExe,
			TempDir:            tempDir,
			pidFn:              func() int { return 5555 },
			verifyRunner: func(_ context.Context, name string, args ...string) ([]byte, error) {
				verifyName = name
				verifyArgs = append([]string(nil), args...)
				out, _ := json.Marshal(authenticodeResult{
					Status:           "Valid",
					Thumbprint:       "0123456789ABCDEF0123456789ABCDEF01234567",
					ThumbprintSHA256: validSHA256,
					Subject:          `CN="Acme, Inc.", O="Acme, Inc.", C=US`,
				})
				return out, nil
			},
			detachRunner: func(_ context.Context, dir, name string, args ...string) error {
				detachDir = dir
				detachName = name
				detachArgs = append([]string(nil), args...)
				scriptPath := args[len(args)-1]
				b, err := os.ReadFile(scriptPath)
				if err != nil {
					return err
				}
				scriptContents = string(b)
				return nil
			},
		}

		if err := a.CanApply(t.Context(), Target{}); err != nil {
			t.Fatalf("CanApply: %v", err)
		}
		if err := a.Apply(t.Context(), StagedUpdate{FilePath: msiPath}); err != nil {
			t.Fatalf("Apply: %v", err)
		}

		if verifyName != "powershell.exe" {
			t.Fatalf("verifyRunner name = %q, want powershell.exe", verifyName)
		}
		if len(verifyArgs) < 4 || verifyArgs[0] != "-NoProfile" || verifyArgs[1] != "-NonInteractive" || verifyArgs[2] != "-Command" {
			t.Fatalf("unexpected verifyRunner args: %v", verifyArgs)
		}
		if !strings.Contains(verifyArgs[3], "Get-AuthenticodeSignature -LiteralPath") {
			t.Fatalf("verify command missing Get-AuthenticodeSignature: %s", verifyArgs[3])
		}

		if detachDir != tempDir {
			t.Fatalf("detach working dir = %q, want %q (outside install dir)", detachDir, tempDir)
		}
		if detachName != "powershell.exe" {
			t.Fatalf("detachRunner name = %q, want powershell.exe", detachName)
		}
		if len(detachArgs) < 8 || detachArgs[len(detachArgs)-2] != "-File" {
			t.Fatalf("unexpected detachRunner args: %v", detachArgs)
		}

		// Verify generated helper script waits for all PIDs with per-PID deadlines,
		// aborts without running msiexec if a PID survives its deadline, runs
		// msiexec.exe /i "<stagedMSI>" /qn /norestart, relaunches GUI, and cleans up.
		for _, wantSubstr := range []string{
			"$waitPids = @(4321, 9876, 5555)",
			"$waitSeconds = 45",
			"$pidDeadline = [DateTime]::UtcNow.AddSeconds($waitSeconds)",
			"Get-Process -Id $targetPid -ErrorAction SilentlyContinue",
			"if ($null -ne (Get-Process -Id $targetPid -ErrorAction SilentlyContinue))",
			"exit 1",
			"Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/i', ('\"' + $msiPath + '\"'), '/qn', '/norestart') -Wait -NoNewWindow -PassThru",
			"if ($proc.ExitCode -eq 0 -or $proc.ExitCode -eq 3010)",
			"Start-Process -FilePath '" + relaunchExe + "'",
			"Remove-Item -LiteralPath $helperDir -Recurse -Force -ErrorAction SilentlyContinue",
		} {
			if !strings.Contains(scriptContents, wantSubstr) {
				t.Fatalf("generated script missing %q:\n%s", wantSubstr, scriptContents)
			}
		}
		exitIdx := strings.Index(scriptContents, "exit 1")
		msiIdx := strings.Index(scriptContents, "Start-Process -FilePath 'msiexec.exe'")
		if exitIdx < 0 || msiIdx < 0 || exitIdx > msiIdx {
			t.Fatalf("expected timeout abort (exit 1) BEFORE msiexec invocation:\n%s", scriptContents)
		}
	})

	t.Run("Windows profile paths with apostrophes are accepted and safely escaped", func(t *testing.T) {
		base := t.TempDir()
		aposTemp := filepath.Join(base, "Users", "O'Brien", "Temp")
		if err := os.MkdirAll(aposTemp, 0o755); err != nil {
			t.Fatalf("mkdir apostrophe temp: %v", err)
		}
		msiPath := writeFakeMSI(t, aposTemp, "MyApp.msi")
		relaunchExe := `C:\Users\O'Brien\AppData\Local\Programs\MyApp\MyApp.exe`
		statusPath := filepath.Join(aposTemp, "msi-status.txt")

		var verifyCmd, scriptContents string
		a := &MSIApplier{
			ExpectedPublisher: "Acme Corp",
			WaitPIDs:          []int{9001},
			RelaunchExe:       relaunchExe,
			StatusPath:        statusPath,
			TempDir:           aposTemp,
			verifyRunner: func(_ context.Context, _ string, args ...string) ([]byte, error) {
				verifyCmd = args[len(args)-1]
				return []byte(`{"Status":"Valid","Thumbprint":"0123456789ABCDEF0123456789ABCDEF01234567","Subject":"CN=Acme Corp, C=US"}`), nil
			},
			detachRunner: func(_ context.Context, _ string, _ string, args ...string) error {
				b, err := os.ReadFile(args[len(args)-1])
				if err != nil {
					return err
				}
				scriptContents = string(b)
				return nil
			},
		}

		if err := a.CanApply(t.Context(), Target{}); err != nil {
			t.Fatalf("CanApply with apostrophe path: %v", err)
		}
		if err := a.Apply(t.Context(), StagedUpdate{FilePath: msiPath}); err != nil {
			t.Fatalf("Apply with apostrophe path: %v", err)
		}
		if !strings.Contains(verifyCmd, "O''Brien") {
			t.Fatalf("verify command did not double apostrophe for PowerShell literal: %s", verifyCmd)
		}
		for _, want := range []string{
			"O''Brien",
			`Start-Process -FilePath 'C:\Users\O''Brien\AppData\Local\Programs\MyApp\MyApp.exe'`,
			"$statusPath = '",
			`Set-Content -LiteralPath $statusPath -Value ("timeout pid=$targetPid")`,
			`Set-Content -LiteralPath $statusPath -Value ("exit=" + $proc.ExitCode)`,
		} {
			if !strings.Contains(scriptContents, want) {
				t.Fatalf("script missing %q:\n%s", want, scriptContents)
			}
		}
	})

	t.Run("unsafe MSI and RelaunchExe paths rejected", func(t *testing.T) {
		badMSIPaths := []string{
			"",
			"/tmp/not-an-msi.exe",
			`/tmp/app.msi"; calc.exe`,
			`/tmp/app.msi' ; rm -rf /`,
			`/tmp/$(whoami).msi`,
			"/tmp/app.msi\ncalc.exe",
			`/tmp/foo/../evil.msi`,
			`/tmp/app.msi:ads`,
			`\\attacker\share\evil.msi`,
			`/tmp/app.msi|calc`,
			`/tmp/app.msi&calc`,
		}
		for _, bad := range badMSIPaths {
			a := &MSIApplier{
				InsecureSkipAuthenticode: true,
				TempDir:                  t.TempDir(),
				detachRunner: func(context.Context, string, string, ...string) error {
					t.Fatalf("detachRunner must not run for unsafe MSI path %q", bad)
					return nil
				},
			}
			if err := a.Apply(t.Context(), StagedUpdate{FilePath: bad}); !errors.Is(err, ErrUnsafeArchivePath) {
				t.Fatalf("Apply(%q) err = %v, want ErrUnsafeArchivePath", bad, err)
			}
		}

		badRelaunch := []string{
			`relative\MyApp.exe`,
			`C:\Program Files\MyApp\app.exe'; calc.exe`,
			`C:\Program Files\MyApp\app.exe" & calc`,
			`C:\Program Files\MyApp\..\evil.exe`,
			`\\attacker\share\app.exe`,
			`C:\Program Files\MyApp\app.exe:ads`,
		}
		msiPath := writeFakeMSI(t, t.TempDir(), "ok.msi")
		for _, bad := range badRelaunch {
			a := &MSIApplier{
				InsecureSkipAuthenticode: true,
				RelaunchExe:              bad,
				TempDir:                  t.TempDir(),
				detachRunner: func(context.Context, string, string, ...string) error {
					t.Fatalf("detachRunner must not run for unsafe RelaunchExe %q", bad)
					return nil
				},
			}
			if err := a.CanApply(t.Context(), Target{}); !errors.Is(err, ErrUnsafeArchivePath) {
				t.Fatalf("CanApply(RelaunchExe=%q) err = %v, want ErrUnsafeArchivePath", bad, err)
			}
			if err := a.Apply(t.Context(), StagedUpdate{FilePath: msiPath}); !errors.Is(err, ErrUnsafeArchivePath) {
				t.Fatalf("Apply(RelaunchExe=%q) err = %v, want ErrUnsafeArchivePath", bad, err)
			}
		}
	})

	t.Run("non-windows default without injected runner returns ErrUnsupportedPlatform", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			return
		}
		a := &MSIApplier{ExpectedPublisher: "Acme Corp"}
		if err := a.CanApply(t.Context(), Target{}); !errors.Is(err, ErrUnsupportedPlatform) {
			t.Fatalf("CanApply err = %v, want ErrUnsupportedPlatform", err)
		}
		if err := a.Apply(t.Context(), StagedUpdate{FilePath: "/tmp/app.msi"}); !errors.Is(err, ErrUnsupportedPlatform) {
			t.Fatalf("Apply err = %v, want ErrUnsupportedPlatform", err)
		}
	})
}

func TestMSIApplier_EndToEndWithUpdaterAndSharedLock(t *testing.T) {
	tmp := t.TempDir()
	tempDir := t.TempDir()
	lockPath := filepath.Join(tmp, "shared.lock")
	exePath := filepath.Join(tmp, "myapp.exe")
	_ = os.WriteFile(exePath, []byte("v1"), 0o755)

	pub, priv, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	msiBytes := []byte("signed-msi-payload")
	assetName := "MyApp_0.2.0_windows_amd64.msi"
	cs := fmt.Sprintf("%s  %s\n", SHA256Bytes(msiBytes), assetName)
	sig, err := Sign(priv, "ci-1", []byte(cs))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	srv := newBundleTestServer(t, "v0.2.0", assetName, msiBytes, []byte(cs), sig)
	src, err := NewGitHubSource(GitHubConfig{
		Owner: "acme", Repo: "myapp", BaseURL: srv.URL, HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewGitHubSource: %v", err)
	}

	var launchedScript string
	applier := &MSIApplier{
		ExpectedPublisher: "Acme Corp",
		LockPath:          lockPath,
		IncludeCurrentPID: true,
		TempDir:           tempDir,
		verifyRunner: func(context.Context, string, ...string) ([]byte, error) {
			return []byte(`{"Status":"Valid","Thumbprint":"0123456789ABCDEF0123456789ABCDEF01234567","Subject":"CN=Acme Corp, C=US"}`), nil
		},
		detachRunner: func(_ context.Context, _ string, _ string, args ...string) error {
			launchedScript = args[len(args)-1]
			return nil
		},
	}

	u, err := New(Config{
		AppName:        "MyApp",
		CurrentVersion: "v0.1.0",
		Source:         src,
		Applier:        applier,
		PublicKeys:     []PublicKey{{KID: "ci-1", Key: pub}},
		ExecutablePath: exePath,
		LockPath:       lockPath,
		GOOS:           "windows",
		GOARCH:         "amd64",
		detectFn:       func(string) ManagerInfo { return ManagerInfo{Kind: ManagerNone} },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	res, err := u.Apply(t.Context())
	if err != nil {
		t.Fatalf("Updater.Apply(MSIApplier): %v", err)
	}
	if !res.SignatureVerified || res.NewVersion.String() != "v0.2.0" {
		t.Fatalf("unexpected ApplyResult: %+v", res)
	}
	// Verify staged MSI and helper script still exist AFTER Updater.Apply returned
	// (surviving Updater's defer os.RemoveAll(stageDir)).
	if _, err := os.Stat(launchedScript); err != nil {
		t.Fatalf("helper script %s missing after Updater.Apply returned: %v", launchedScript, err)
	}
	stagedMSI := filepath.Join(filepath.Dir(launchedScript), assetName)
	gotBytes, err := os.ReadFile(stagedMSI)
	if err != nil || string(gotBytes) != string(msiBytes) {
		t.Fatalf("staged MSI %s missing or corrupted after Updater.Apply: err=%v", stagedMSI, err)
	}
}
