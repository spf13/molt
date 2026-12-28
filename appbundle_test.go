package molt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

type httptestServerFixture struct {
	*httptest.Server
}

func newBundleTestServer(t *testing.T, version, assetName string, assetBytes, checksumsBytes, checksumsSig []byte) *httptestServerFixture {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/acme/myapp/releases/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": version,
				"html_url": srv.URL + "/releases/" + version,
				"assets": []map[string]any{
					{"name": assetName, "browser_download_url": srv.URL + "/dl/" + assetName},
					{"name": "checksums.txt", "browser_download_url": srv.URL + "/dl/checksums.txt"},
					{"name": "checksums.txt.sig", "browser_download_url": srv.URL + "/dl/checksums.txt.sig"},
				},
			})
		case "/dl/" + assetName:
			_, _ = w.Write(assetBytes)
		case "/dl/checksums.txt":
			_, _ = w.Write(checksumsBytes)
		case "/dl/checksums.txt.sig":
			_, _ = w.Write(checksumsSig)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return &httptestServerFixture{Server: srv}
}

type recordedCmd struct {
	name string
	args []string
}

func createFakeAppBundle(t *testing.T, appDir, marker string) {
	t.Helper()
	binDir := filepath.Join(appDir, "Contents", "MacOS")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", binDir, err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "myapp"), []byte(marker), 0o755); err != nil {
		t.Fatalf("write app binary: %v", err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "mycli"), []byte("cli-"+marker), 0o755); err != nil {
		t.Fatalf("write companion cli: %v", err)
	}
}

func readAppMarker(t *testing.T, appDir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(appDir, "Contents", "MacOS", "myapp"))
	if err != nil {
		t.Fatalf("read marker from %s: %v", appDir, err)
	}
	return string(b)
}

func TestAppBundleApplier_AppTranslocationRejectedBeforeDownload(t *testing.T) {
	a := &AppBundleApplier{
		TeamID: "ABCDE12345",
		runner: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			t.Fatal("runner must not be called for translocated app")
			return nil, nil
		},
	}

	target := Target{
		ExecutablePath: "/private/var/folders/xx/abc/T/AppTranslocation/1111-2222/d/MyApp.app/Contents/MacOS/MyApp",
		ResolvedPath:   "/private/var/folders/xx/abc/T/AppTranslocation/1111-2222/d/MyApp.app/Contents/MacOS/MyApp",
		AppName:        "MyApp",
	}

	err := a.CanApply(t.Context(), target)
	if !errors.Is(err, ErrAppTranslocated) {
		t.Fatalf("CanApply err = %v, want ErrAppTranslocated", err)
	}
	wantMsg := "move MyApp.app to /Applications before updating"
	if !strings.Contains(err.Error(), wantMsg) {
		t.Fatalf("CanApply error %q missing actionable message %q", err.Error(), wantMsg)
	}
}

func TestAppBundleApplier_NonWritableFallbackAndError(t *testing.T) {
	tmp := t.TempDir()
	appPath := filepath.Join(tmp, "MyApp.app")
	createFakeAppBundle(t, appPath, "v1")

	dmgPath := filepath.Join(tmp, "MyApp-v2.dmg")
	if err := os.WriteFile(dmgPath, []byte("dmg"), 0o644); err != nil {
		t.Fatalf("write dmg: %v", err)
	}
	zipPath := filepath.Join(tmp, "MyApp-v2.zip")
	if err := os.WriteFile(zipPath, []byte("zip"), 0o644); err != nil {
		t.Fatalf("write zip: %v", err)
	}

	t.Run("CanApply returns ErrNotWritable when OnNotWritable is nil", func(t *testing.T) {
		a := &AppBundleApplier{
			AppPath:    appPath,
			TeamID:     "ABCDE12345",
			writableFn: func(string) error { return errors.New("permission denied") },
			runner:     func(context.Context, string, ...string) ([]byte, error) { return nil, nil },
		}
		err := a.CanApply(t.Context(), Target{ExecutablePath: appPath})
		if !errors.Is(err, ErrNotWritable) {
			t.Fatalf("CanApply err = %v, want ErrNotWritable", err)
		}
	})

	t.Run("Apply invokes OnNotWritable callback cleanly", func(t *testing.T) {
		called := false
		var gotPath string
		a := &AppBundleApplier{
			AppPath:    appPath,
			TeamID:     "ABCDE12345",
			writableFn: func(string) error { return errors.New("read-only") },
			runner: func(context.Context, string, ...string) ([]byte, error) {
				t.Fatal("runner must not be called when OnNotWritable handles fallback")
				return nil, nil
			},
			OnNotWritable: func(_ context.Context, staged StagedUpdate) error {
				called = true
				gotPath = staged.FilePath
				return nil
			},
		}
		// CanApply allows download to proceed when OnNotWritable is configured.
		if err := a.CanApply(t.Context(), Target{ExecutablePath: appPath}); err != nil {
			t.Fatalf("CanApply with OnNotWritable: %v", err)
		}
		if err := a.Apply(t.Context(), StagedUpdate{FilePath: dmgPath, Target: Target{ExecutablePath: appPath}}); err != nil {
			t.Fatalf("Apply with OnNotWritable: %v", err)
		}
		if !called || gotPath != dmgPath {
			t.Fatalf("OnNotWritable called=%v path=%q, want true %q", called, gotPath, dmgPath)
		}
		if got := readAppMarker(t, appPath); got != "v1" {
			t.Fatalf("live .app modified: %q", got)
		}
	})

	t.Run("Apply defaults to opening verified .dmg in Finder when not writable", func(t *testing.T) {
		var cmds []recordedCmd
		a := &AppBundleApplier{
			AppPath:          appPath,
			TeamID:           "ABCDE12345",
			AllowDMGFallback: true,
			writableFn:       func(string) error { return errors.New("permission denied") },
			runner: func(_ context.Context, name string, args ...string) ([]byte, error) {
				cmds = append(cmds, recordedCmd{name: name, args: args})
				return nil, nil
			},
		}
		if err := a.Apply(t.Context(), StagedUpdate{FilePath: dmgPath, Target: Target{ExecutablePath: appPath}}); err != nil {
			t.Fatalf("Apply(.dmg fallback): %v", err)
		}
		want := []recordedCmd{{name: "open", args: []string{dmgPath}}}
		if !reflect.DeepEqual(cmds, want) {
			t.Fatalf("commands = %+v, want %+v", cmds, want)
		}
	})

	t.Run("Apply returns ErrNotWritable cleanly for non-.dmg when OnNotWritable is nil", func(t *testing.T) {
		a := &AppBundleApplier{
			AppPath:    appPath,
			TeamID:     "ABCDE12345",
			writableFn: func(string) error { return errors.New("permission denied") },
			runner: func(context.Context, string, ...string) ([]byte, error) {
				t.Fatal("runner must not be called when non-writable and no .dmg fallback")
				return nil, nil
			},
		}
		err := a.Apply(t.Context(), StagedUpdate{FilePath: zipPath, Target: Target{ExecutablePath: appPath}})
		if !errors.Is(err, ErrNotWritable) {
			t.Fatalf("Apply err = %v, want ErrNotWritable", err)
		}
		if got := readAppMarker(t, appPath); got != "v1" {
			t.Fatalf("live .app modified: %q", got)
		}
	})
}

func TestAppBundleApplier_BusyCheckBlocksBeforeTouchingApp(t *testing.T) {
	tmp := t.TempDir()
	appPath := filepath.Join(tmp, "MyApp.app")
	createFakeAppBundle(t, appPath, "v1")
	zipPath := filepath.Join(tmp, "MyApp-v2.zip")
	if err := os.WriteFile(zipPath, []byte("zip"), 0o644); err != nil {
		t.Fatalf("write zip: %v", err)
	}

	stopCalled := false
	a := &AppBundleApplier{
		AppPath: appPath,
		TeamID:  "ABCDE12345",
		BusyCheck: func(context.Context) error {
			return errors.New("export job running")
		},
		StopRunning: func(context.Context) (bool, error) {
			stopCalled = true
			return true, nil
		},
		runner: func(context.Context, string, ...string) ([]byte, error) {
			t.Fatal("runner must not be invoked when BusyCheck fails")
			return nil, nil
		},
	}

	err := a.Apply(t.Context(), StagedUpdate{FilePath: zipPath, Target: Target{ExecutablePath: appPath}})
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("Apply err = %v, want ErrBusy", err)
	}
	if stopCalled {
		t.Fatalf("StopRunning must not be called when BusyCheck fails")
	}
	if got := readAppMarker(t, appPath); got != "v1" {
		t.Fatalf("live .app modified: %q", got)
	}
}

func TestAppBundleApplier_TeamIDValidationRejectsInjection(t *testing.T) {
	tmp := t.TempDir()
	appPath := filepath.Join(tmp, "MyApp.app")
	createFakeAppBundle(t, appPath, "v1")
	zipPath := filepath.Join(tmp, "MyApp-v2.zip")
	if err := os.WriteFile(zipPath, []byte("zip"), 0o644); err != nil {
		t.Fatalf("write zip: %v", err)
	}

	badTeamIDs := []string{
		"",
		"SHORT",
		"TOOLONG12345",
		`'; rm -rf /`,
		`ABCDE1234"`,
		"ABCDE 1234",
		"ABCDE-1234",
		"ABCDE1234\n",
	}

	for _, bad := range badTeamIDs {
		t.Run(fmt.Sprintf("teamID=%q", bad), func(t *testing.T) {
			a := &AppBundleApplier{
				AppPath: appPath,
				TeamID:  bad,
				runner: func(context.Context, string, ...string) ([]byte, error) {
					t.Fatalf("runner must not be called for invalid TeamID %q", bad)
					return nil, nil
				},
			}
			if err := a.CanApply(t.Context(), Target{ExecutablePath: appPath}); !errors.Is(err, ErrCodeSignInvalid) {
				t.Fatalf("CanApply(%q) err = %v, want ErrCodeSignInvalid", bad, err)
			}
			if err := a.Apply(t.Context(), StagedUpdate{FilePath: zipPath, Target: Target{ExecutablePath: appPath}}); !errors.Is(err, ErrCodeSignInvalid) {
				t.Fatalf("Apply(%q) err = %v, want ErrCodeSignInvalid", bad, err)
			}
		})
	}
}

func TestAppBundleApplier_CodeSignAndGatekeeperFailClosedCleansStage(t *testing.T) {
	cases := []struct {
		name     string
		failStep string
	}{
		{name: "codesign strict verify fails", failStep: "strict"},
		{name: "codesign TeamID requirement fails", failStep: "teamid"},
		{name: "spctl gatekeeper assessment fails", failStep: "spctl"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			appPath := filepath.Join(tmp, "MyApp.app")
			createFakeAppBundle(t, appPath, "v1-live")
			zipPath := filepath.Join(tmp, "MyApp-v2.zip")
			if err := os.WriteFile(zipPath, []byte("zip"), 0o644); err != nil {
				t.Fatalf("write zip: %v", err)
			}

			stopCalled := false
			a := &AppBundleApplier{
				AppPath: appPath,
				TeamID:  "TEAM123456",
				pidFn:   func() int { return 4242 },
				StopRunning: func(context.Context) (bool, error) {
					stopCalled = true
					return true, nil
				},
				runner: func(_ context.Context, name string, args ...string) ([]byte, error) {
					switch {
					case name == "ditto":
						extractDir := args[len(args)-1]
						createFakeAppBundle(t, filepath.Join(extractDir, "MyApp.app"), "v2-untrusted")
						return nil, nil
					case name == "codesign" && len(args) >= 4 && args[1] == "--deep":
						if tc.failStep == "strict" {
							return []byte("invalid signature"), errors.New("exit status 1")
						}
						return nil, nil
					case name == "codesign" && len(args) >= 3 && args[1] == "-R":
						if tc.failStep == "teamid" {
							return []byte("designated requirement failed"), errors.New("exit status 3")
						}
						return nil, nil
					case name == "spctl":
						if tc.failStep == "spctl" {
							return []byte("rejected"), errors.New("exit status 3")
						}
						return nil, nil
					default:
						return nil, fmt.Errorf("unexpected command %s %v", name, args)
					}
				},
			}

			err := a.Apply(t.Context(), StagedUpdate{FilePath: zipPath, Target: Target{ExecutablePath: appPath}})
			if !errors.Is(err, ErrCodeSignInvalid) {
				t.Fatalf("Apply err = %v, want ErrCodeSignInvalid", err)
			}
			if stopCalled {
				t.Fatalf("StopRunning must not be called when verification fails")
			}
			if got := readAppMarker(t, appPath); got != "v1-live" {
				t.Fatalf("live .app modified after verification failure: %q", got)
			}
			stagedPath := filepath.Join(tmp, ".MyApp.app.new.4242")
			if _, statErr := os.Stat(stagedPath); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("staged app %s was not removed after verification failure", stagedPath)
			}
		})
	}
}

func TestAppBundleApplier_HappyPathSequenceAndRollback(t *testing.T) {
	t.Run("happy path exact command sequence, atomic swap, and relaunch", func(t *testing.T) {
		tmp := t.TempDir()
		appPath := filepath.Join(tmp, "MyApp.app")
		createFakeAppBundle(t, appPath, "v1-old")
		zipPath := filepath.Join(tmp, "MyApp-v2.zip")
		if err := os.WriteFile(zipPath, []byte("zip"), 0o644); err != nil {
			t.Fatalf("write zip: %v", err)
		}
		lockPath := filepath.Join(tmp, "update.lock")

		var cmds []recordedCmd
		var extractDirUsed string
		stopCalled := false

		a := &AppBundleApplier{
			TeamID:   "TEAM998877",
			LockPath: lockPath,
			pidFn:    func() int { return 7777 },
			BusyCheck: func(context.Context) error {
				return nil
			},
			StopRunning: func(context.Context) (bool, error) {
				stopCalled = true
				return true, nil
			},
			runner: func(_ context.Context, name string, args ...string) ([]byte, error) {
				cmds = append(cmds, recordedCmd{name: name, args: append([]string(nil), args...)})
				if name == "ditto" {
					extractDirUsed = args[len(args)-1]
					createFakeAppBundle(t, filepath.Join(extractDirUsed, "MyApp.app"), "v2-new")
					// Include __MACOSX dir to verify it is ignored cleanly.
					_ = os.MkdirAll(filepath.Join(extractDirUsed, "__MACOSX"), 0o755)
				}
				return nil, nil
			},
		}

		// Simulate symlinked companion CLI target (/usr/local/bin/mycli -> MyApp.app/Contents/MacOS/mycli).
		target := Target{
			ExecutablePath: "/usr/local/bin/mycli",
			ResolvedPath:   filepath.Join(appPath, "Contents", "MacOS", "mycli"),
			AppName:        "MyApp",
		}
		if err := a.CanApply(t.Context(), target); err != nil {
			t.Fatalf("CanApply: %v", err)
		}
		if err := a.Apply(t.Context(), StagedUpdate{FilePath: zipPath, Target: target}); err != nil {
			t.Fatalf("Apply: %v", err)
		}

		if !stopCalled {
			t.Fatalf("expected StopRunning to be called")
		}

		stagedApp := filepath.Join(tmp, ".MyApp.app.new.7777")
		wantCmds := []recordedCmd{
			{name: "ditto", args: []string{"-x", "-k", zipPath, extractDirUsed}},
			{name: "codesign", args: []string{"--verify", "--deep", "--strict", "--verbose=2", stagedApp}},
			{name: "codesign", args: []string{"--verify", "-R", `=anchor apple generic and certificate leaf[subject.OU] = "TEAM998877"`, stagedApp}},
			{name: "spctl", args: []string{"--assess", "--type", "execute", stagedApp}},
			{name: "open", args: []string{"-n", appPath}},
		}
		if !reflect.DeepEqual(cmds, wantCmds) {
			t.Fatalf("command sequence mismatch:\ngot:  %+v\nwant: %+v", cmds, wantCmds)
		}

		if got := readAppMarker(t, appPath); got != "v2-new" {
			t.Fatalf("live .app marker = %q, want v2-new", got)
		}
		cliBytes, err := os.ReadFile(filepath.Join(appPath, "Contents", "MacOS", "mycli"))
		if err != nil || string(cliBytes) != "cli-v2-new" {
			t.Fatalf("bundled companion CLI not atomically synced: bytes=%q err=%v", cliBytes, err)
		}
		for _, leftover := range []string{stagedApp, filepath.Join(tmp, ".MyApp.app.old.7777")} {
			if _, err := os.Stat(leftover); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("leftover directory %s still exists", leftover)
			}
		}
	})

	t.Run("relaunch failure returns ErrRelaunchFailed after swap", func(t *testing.T) {
		tmp := t.TempDir()
		appPath := filepath.Join(tmp, "MyApp.app")
		createFakeAppBundle(t, appPath, "v1-old")
		zipPath := filepath.Join(tmp, "MyApp-v2.zip")
		if err := os.WriteFile(zipPath, []byte("zip"), 0o644); err != nil {
			t.Fatalf("write zip: %v", err)
		}

		a := &AppBundleApplier{
			AppPath:  appPath,
			TeamID:   "TEAM998877",
			Relaunch: true,
			pidFn:    func() int { return 9999 },
			runner: func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name == "ditto" {
					createFakeAppBundle(t, filepath.Join(args[len(args)-1], "MyApp.app"), "v2-new")
				}
				if name == "open" {
					return nil, errors.New("launchservices unavailable")
				}
				return nil, nil
			},
		}

		err := a.Apply(t.Context(), StagedUpdate{FilePath: zipPath, Target: Target{ExecutablePath: appPath}})
		if !errors.Is(err, ErrRelaunchFailed) {
			t.Fatalf("Apply err = %v, want ErrRelaunchFailed", err)
		}
		if !strings.Contains(err.Error(), "launchservices unavailable") {
			t.Fatalf("Apply err = %v, want wrapped open error", err)
		}
		if got := readAppMarker(t, appPath); got != "v2-new" {
			t.Fatalf("live .app marker = %q, want v2-new", got)
		}
	})

	t.Run("recovers stale .old sibling and sweeps leftovers after a crash between renames", func(t *testing.T) {
		tmp := t.TempDir()
		appPath := filepath.Join(tmp, "MyApp.app")
		createFakeAppBundle(t, appPath, "v1-original")
		zipPath := filepath.Join(tmp, "MyApp-v2.zip")
		if err := os.WriteFile(zipPath, []byte("zip"), 0o644); err != nil {
			t.Fatalf("write zip: %v", err)
		}

		// Simulate a crash between the two swap renames: the backup rename succeeds,
		// the staged rename fails, and rollback also fails, leaving targetApp absent.
		lockPath := filepath.Join(tmp, "update.lock")
		renameCalls := 0
		crashed := &AppBundleApplier{
			AppPath:  appPath,
			TeamID:   "TEAM998877",
			LockPath: lockPath,
			pidFn:    func() int { return 1111 },
			runner: func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name == "ditto" {
					createFakeAppBundle(t, filepath.Join(args[len(args)-1], "MyApp.app"), "v2-aborted")
				}
				return nil, nil
			},
			renameFn: func(oldpath, newpath string) error {
				renameCalls++
				if renameCalls >= 2 {
					return errors.New("simulated crash between renames")
				}
				return os.Rename(oldpath, newpath)
			},
		}
		if err := crashed.Apply(t.Context(), StagedUpdate{FilePath: zipPath, Target: Target{ExecutablePath: appPath}}); err == nil {
			t.Fatal("expected first Apply to fail mid-swap")
		}
		if _, err := os.Lstat(appPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected targetApp missing after simulated crash, stat err=%v", err)
		}
		oldBackup := filepath.Join(tmp, ".MyApp.app.old.1111")
		if _, err := os.Lstat(oldBackup); err != nil {
			t.Fatalf("expected backup %s after simulated crash: %v", oldBackup, err)
		}
		staleNew := filepath.Join(tmp, ".MyApp.app.new.2222")
		staleExtract := filepath.Join(tmp, ".MyApp.app.extract-stale")
		userOld := filepath.Join(tmp, ".MyApp.app.old.manual")
		userNew := filepath.Join(tmp, ".MyApp.app.new.draft")
		for _, p := range []string{staleNew, staleExtract, userOld, userNew} {
			if err := os.MkdirAll(p, 0o700); err != nil {
				t.Fatalf("create stale sibling %s: %v", p, err)
			}
		}

		// Next update restores the lone numeric .old backup before staging and then swaps.
		recovered := &AppBundleApplier{
			AppPath:  appPath,
			TeamID:   "TEAM998877",
			LockPath: lockPath,
			pidFn:    func() int { return 3333 },
			runner: func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name == "ditto" {
					createFakeAppBundle(t, filepath.Join(args[len(args)-1], "MyApp.app"), "v2-new")
				}
				return nil, nil
			},
		}
		if err := recovered.Apply(t.Context(), StagedUpdate{FilePath: zipPath, Target: Target{ExecutablePath: appPath}}); err != nil {
			t.Fatalf("recovery Apply: %v", err)
		}
		if got := readAppMarker(t, appPath); got != "v2-new" {
			t.Fatalf("live .app marker = %q, want v2-new", got)
		}
		for _, leftover := range []string{oldBackup, staleNew, staleExtract, filepath.Join(tmp, ".MyApp.app.old.3333")} {
			if _, err := os.Lstat(leftover); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("leftover %s still exists (err=%v)", leftover, err)
			}
		}
		for _, preserved := range []string{userOld, userNew} {
			if _, err := os.Lstat(preserved); err != nil {
				t.Fatalf("user file %s was removed: %v", preserved, err)
			}
		}
	})

	t.Run("rollback restores live .app if second rename fails", func(t *testing.T) {
		tmp := t.TempDir()
		appPath := filepath.Join(tmp, "MyApp.app")
		createFakeAppBundle(t, appPath, "v1-original")
		zipPath := filepath.Join(tmp, "MyApp-v2.zip")
		if err := os.WriteFile(zipPath, []byte("zip"), 0o644); err != nil {
			t.Fatalf("write zip: %v", err)
		}

		renameCalls := 0
		a := &AppBundleApplier{
			AppPath:  appPath,
			TeamID:   "TEAM998877",
			Relaunch: true,
			pidFn:    func() int { return 8888 },
			runner: func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name == "ditto" {
					createFakeAppBundle(t, filepath.Join(args[len(args)-1], "MyApp.app"), "v2-broken")
				}
				if name == "open" {
					t.Fatal("open must not be called when swap fails and rolls back")
				}
				return nil, nil
			},
			renameFn: func(oldpath, newpath string) error {
				renameCalls++
				if renameCalls == 2 {
					return errors.New("simulated second rename failure")
				}
				return os.Rename(oldpath, newpath)
			},
		}

		err := a.Apply(t.Context(), StagedUpdate{FilePath: zipPath, Target: Target{ExecutablePath: appPath}})
		if err == nil {
			t.Fatalf("expected error on simulated second rename failure")
		}
		if renameCalls != 3 {
			t.Fatalf("expected 3 rename calls (backup, failed swap, rollback), got %d", renameCalls)
		}
		if got := readAppMarker(t, appPath); got != "v1-original" {
			t.Fatalf("live .app after rollback = %q, want v1-original", got)
		}
		stagedApp := filepath.Join(tmp, ".MyApp.app.new.8888")
		if _, statErr := os.Stat(stagedApp); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("staged app %s still exists after rollback", stagedApp)
		}
	})

	t.Run("shared LockPath prevents concurrent GUI and CLI updates", func(t *testing.T) {
		tmp := t.TempDir()
		appPath := filepath.Join(tmp, "MyApp.app")
		createFakeAppBundle(t, appPath, "v1")
		zipPath := filepath.Join(tmp, "MyApp-v2.zip")
		_ = os.WriteFile(zipPath, []byte("zip"), 0o644)
		lockPath := filepath.Join(tmp, "shared.lock")

		unlock, err := Lock(lockPath)
		if err != nil {
			t.Fatalf("Lock: %v", err)
		}
		defer func() { _ = unlock() }()

		a := &AppBundleApplier{
			AppPath:  appPath,
			TeamID:   "TEAM998877",
			LockPath: lockPath,
			runner:   func(context.Context, string, ...string) ([]byte, error) { return nil, nil },
		}
		if err := a.Apply(t.Context(), StagedUpdate{FilePath: zipPath, Target: Target{ExecutablePath: appPath}}); !errors.Is(err, ErrLocked) {
			t.Fatalf("Apply with held lock err = %v, want ErrLocked", err)
		}
	})

	t.Run("non-darwin default without injected runner returns ErrUnsupportedPlatform", func(t *testing.T) {
		if runtime.GOOS == "darwin" {
			return
		}
		a := &AppBundleApplier{AppPath: "/Applications/MyApp.app", TeamID: "TEAM998877"}
		if err := a.CanApply(t.Context(), Target{ExecutablePath: "/Applications/MyApp.app"}); !errors.Is(err, ErrUnsupportedPlatform) {
			t.Fatalf("CanApply err = %v, want ErrUnsupportedPlatform", err)
		}
		if err := a.Apply(t.Context(), StagedUpdate{FilePath: "/tmp/a.zip", Target: Target{ExecutablePath: "/Applications/MyApp.app"}}); !errors.Is(err, ErrUnsupportedPlatform) {
			t.Fatalf("Apply err = %v, want ErrUnsupportedPlatform", err)
		}
	})
}

func TestAppBundleApplier_RecoverSiblings(t *testing.T) {
	t.Run("target missing with multiple backups errors and preserves every backup", func(t *testing.T) {
		tmp := t.TempDir()
		targetApp := filepath.Join(tmp, "MyApp.app")
		backup1 := filepath.Join(tmp, ".MyApp.app.old.111")
		backup2 := filepath.Join(tmp, ".MyApp.app.old.222")
		createFakeAppBundle(t, backup1, "backup-1")
		createFakeAppBundle(t, backup2, "backup-2")
		staleNew := filepath.Join(tmp, ".MyApp.app.new.333")
		staleExtract := filepath.Join(tmp, ".MyApp.app.extract-left")
		for _, p := range []string{staleNew, staleExtract} {
			if err := os.MkdirAll(p, 0o700); err != nil {
				t.Fatalf("create stale sibling %s: %v", p, err)
			}
		}

		a := &AppBundleApplier{}
		err := a.recoverSiblings(tmp, targetApp)
		if err == nil {
			t.Fatal("expected error when target is missing with multiple backups")
		}
		for _, backup := range []string{backup1, backup2} {
			if _, statErr := os.Lstat(backup); statErr != nil {
				t.Fatalf("backup %s was not preserved: %v", backup, statErr)
			}
		}
		if _, statErr := os.Lstat(targetApp); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("target %s unexpectedly exists (err=%v)", targetApp, statErr)
		}
	})

	t.Run("target present still sweeps old new and extract siblings", func(t *testing.T) {
		tmp := t.TempDir()
		targetApp := filepath.Join(tmp, "MyApp.app")
		createFakeAppBundle(t, targetApp, "live")
		oldBackup := filepath.Join(tmp, ".MyApp.app.old.111")
		createFakeAppBundle(t, oldBackup, "old")
		staleNew := filepath.Join(tmp, ".MyApp.app.new.222")
		staleExtract := filepath.Join(tmp, ".MyApp.app.extract-stale")
		otherExtract := filepath.Join(tmp, ".Other.app.extract-live")
		for _, p := range []string{staleNew, staleExtract, otherExtract} {
			if err := os.MkdirAll(p, 0o700); err != nil {
				t.Fatalf("create stale sibling %s: %v", p, err)
			}
		}

		a := &AppBundleApplier{}
		if err := a.recoverSiblings(tmp, targetApp); err != nil {
			t.Fatalf("recoverSiblings: %v", err)
		}
		for _, leftover := range []string{oldBackup, staleNew, staleExtract} {
			if _, statErr := os.Lstat(leftover); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("leftover %s still exists (err=%v)", leftover, statErr)
			}
		}
		if _, statErr := os.Lstat(otherExtract); statErr != nil {
			t.Fatalf("other app's extraction dir %s was removed: %v", otherExtract, statErr)
		}
		if got := readAppMarker(t, targetApp); got != "live" {
			t.Fatalf("live .app marker = %q, want live", got)
		}
	})
}

func TestAppBundleApplier_SkipsSiblingRecoveryWithoutLock(t *testing.T) {
	tmp := t.TempDir()
	appPath := filepath.Join(tmp, "MyApp.app")
	zipPath := filepath.Join(tmp, "MyApp-v2.zip")
	if err := os.WriteFile(zipPath, []byte("zip"), 0o644); err != nil {
		t.Fatalf("write zip: %v", err)
	}
	staleOld := filepath.Join(tmp, ".MyApp.app.old.111")
	createFakeAppBundle(t, staleOld, "v1-backup")
	staleNew := filepath.Join(tmp, ".MyApp.app.new.222")
	staleExtract := filepath.Join(tmp, ".MyApp.app.extract-333")
	for _, p := range []string{staleNew, staleExtract} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatalf("create stale sibling %s: %v", p, err)
		}
	}

	a := &AppBundleApplier{
		AppPath: appPath,
		TeamID:  "TEAM998877",
		pidFn:   func() int { return 4444 },
		runner: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "ditto" {
				createFakeAppBundle(t, filepath.Join(args[len(args)-1], "MyApp.app"), "v2-new")
			}
			return nil, nil
		},
	}
	if err := a.Apply(t.Context(), StagedUpdate{FilePath: zipPath, Target: Target{ExecutablePath: appPath}}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if got := readAppMarker(t, appPath); got != "v2-new" {
		t.Fatalf("live .app marker = %q, want v2-new", got)
	}
	// Without LockPath no lock is held, so sibling recovery must not touch entries
	// another updater could own.
	for _, preserved := range []string{staleOld, staleNew, staleExtract} {
		if _, err := os.Lstat(preserved); err != nil {
			t.Fatalf("sibling %s should be preserved without lock: %v", preserved, err)
		}
	}
}

func TestAppBundleApplier_EndToEndWithUpdaterAndSharedLock(t *testing.T) {
	tmp := t.TempDir()
	appPath := filepath.Join(tmp, "MyApp.app")
	createFakeAppBundle(t, appPath, "v1")
	lockPath := filepath.Join(tmp, "shared.lock")

	pub, priv, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	zipBytes := []byte("signed-app-zip-payload")
	assetName := "MyApp_0.2.0_darwin_universal.zip"
	cs := fmt.Sprintf("%s  %s\n", SHA256Bytes(zipBytes), assetName)
	sig := signRelease(t, priv, "ci-1", "MyApp", "v0.2.0", []byte(cs))

	srv := newBundleTestServer(t, "v0.2.0", assetName, zipBytes, []byte(cs), sig)

	src, err := NewGitHubSource(GitHubConfig{
		Owner: "acme", Repo: "myapp", BaseURL: srv.URL, HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewGitHubSource: %v", err)
	}

	var dittoRan bool
	applier := &AppBundleApplier{
		AppPath:  appPath,
		TeamID:   "TEAM998877",
		LockPath: lockPath,
		runner: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "ditto" {
				dittoRan = true
				createFakeAppBundle(t, filepath.Join(args[len(args)-1], "MyApp.app"), "v2-updater")
			}
			return nil, nil
		},
	}

	u, err := New(Config{
		AppName:        "MyApp",
		CurrentVersion: "v0.1.0",
		Source:         src,
		Applier:        applier,
		PublicKeys:     []PublicKey{{KID: "ci-1", Key: pub}},
		ExecutablePath: filepath.Join(appPath, "Contents", "MacOS", "mycli"),
		LockPath:       lockPath,
		GOOS:           "darwin",
		GOARCH:         "arm64",
		detectFn:       func(string) ManagerInfo { return ManagerInfo{Kind: ManagerNone} },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	res, err := u.Apply(t.Context())
	if err != nil {
		t.Fatalf("Updater.Apply(AppBundleApplier): %v", err)
	}
	if !dittoRan {
		t.Fatalf("expected ditto to extract raw verified zip")
	}
	if !res.SignatureVerified || res.NewVersion.String() != "v0.2.0" {
		t.Fatalf("unexpected ApplyResult: %+v", res)
	}
	if got := readAppMarker(t, appPath); got != "v2-updater" {
		t.Fatalf("live .app marker = %q, want v2-updater", got)
	}
}

func TestAppBundleApplier_DMGFallbackSelectedOverZipWhenNotWritable(t *testing.T) {
	tmp := t.TempDir()
	appPath := filepath.Join(tmp, "MyApp.app")
	createFakeAppBundle(t, appPath, "v1")

	pub, priv, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	zipBytes := []byte("zip-bytes")
	dmgBytes := []byte("dmg-bytes")
	zipName := "MyApp_0.2.0_darwin_universal.zip"
	dmgName := "MyApp_0.2.0_darwin_universal.dmg"
	cs := fmt.Sprintf("%s  %s\n%s  %s\n", SHA256Bytes(zipBytes), zipName, SHA256Bytes(dmgBytes), dmgName)
	sig := signRelease(t, priv, "ci-1", "MyApp", "v0.2.0", []byte(cs))

	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/acme/myapp/releases/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v0.2.0",
				"assets": []map[string]any{
					{"name": zipName, "browser_download_url": srv.URL + "/dl/" + zipName},
					{"name": dmgName, "browser_download_url": srv.URL + "/dl/" + dmgName},
					{"name": "checksums.txt", "browser_download_url": srv.URL + "/dl/checksums.txt"},
					{"name": "checksums.txt.sig", "browser_download_url": srv.URL + "/dl/checksums.txt.sig"},
				},
			})
		case "/dl/" + zipName:
			_, _ = w.Write(zipBytes)
		case "/dl/" + dmgName:
			_, _ = w.Write(dmgBytes)
		case "/dl/checksums.txt":
			_, _ = w.Write([]byte(cs))
		case "/dl/checksums.txt.sig":
			_, _ = w.Write(sig)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	src, err := NewGitHubSource(GitHubConfig{
		Owner: "acme", Repo: "myapp", BaseURL: srv.URL, HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewGitHubSource: %v", err)
	}

	var openedPath string
	applier := &AppBundleApplier{
		AppPath:          appPath,
		TeamID:           "TEAM998877",
		AllowDMGFallback: true,
		writableFn:       func(string) error { return errors.New("read-only /Applications") },
		runner: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name != "open" || len(args) != 1 {
				return nil, fmt.Errorf("unexpected command %s %v", name, args)
			}
			openedPath = args[0]
			return nil, nil
		},
	}

	u, err := New(Config{
		AppName:        "MyApp",
		CurrentVersion: "v0.1.0",
		Source:         src,
		Applier:        applier,
		PublicKeys:     []PublicKey{{KID: "ci-1", Key: pub}},
		ExecutablePath: filepath.Join(appPath, "Contents", "MacOS", "mycli"),
		GOOS:           "darwin",
		GOARCH:         "arm64",
		detectFn:       func(string) ManagerInfo { return ManagerInfo{Kind: ManagerNone} },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	res, err := u.Apply(t.Context())
	if err != nil {
		t.Fatalf("Updater.Apply(.dmg fallback): %v", err)
	}
	if res.Asset.Name != dmgName {
		t.Fatalf("selected asset = %q, want %q", res.Asset.Name, dmgName)
	}
	if openedPath == "" || !strings.HasSuffix(openedPath, ".dmg") {
		t.Fatalf("open was not invoked with .dmg path: %q", openedPath)
	}
	defer func() { _ = os.RemoveAll(filepath.Dir(openedPath)) }()
	if gotBytes, err := os.ReadFile(openedPath); err != nil || string(gotBytes) != string(dmgBytes) {
		t.Fatalf("persisted .dmg %s unreadable after Updater.Apply returned: err=%v", openedPath, err)
	}
}
