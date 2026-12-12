package molt

import (
	"errors"
	"os"
	"testing"
	"time"
)

type fakeFileInfo struct{}

func (fakeFileInfo) Name() string       { return "receipt" }
func (fakeFileInfo) Size() int64        { return 1 }
func (fakeFileInfo) Mode() os.FileMode  { return 0o644 }
func (fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (fakeFileInfo) IsDir() bool        { return false }
func (fakeFileInfo) Sys() any           { return nil }

func TestDetectManagerMatrix(t *testing.T) {
	tests := []struct {
		name           string
		exePath        string
		resolvedPath   string
		existingFiles  map[string]bool
		envVars        map[string]string
		homeDir        string
		goos           string
		pathListSep    string
		cmdSuccess     map[string]bool
		wantKind       ManagerKind
		wantAllowForce bool
		wantCmdCalls   int
	}{
		{
			name:     "homebrew apple silicon cellar",
			exePath:  "/opt/homebrew/Cellar/mycli/1.2.3/bin/mycli",
			wantKind: ManagerHomebrew,
		},
		{
			name:         "homebrew symlink from /usr/local/bin",
			exePath:      "/usr/local/bin/mycli",
			resolvedPath: "/opt/homebrew/Cellar/mycli/1.2.3/bin/mycli",
			wantKind:     ManagerHomebrew,
		},
		{
			name:     "homebrew caskroom",
			exePath:  "/usr/local/Caskroom/mycli/1.2.3/mycli",
			wantKind: ManagerHomebrew,
		},
		{
			name:     "linuxbrew",
			exePath:  "/home/linuxbrew/.linuxbrew/bin/mycli",
			wantKind: ManagerHomebrew,
		},
		{
			name:     "nix store",
			exePath:  "/nix/store/0123456789abcdef-mycli-1.0.0/bin/mycli",
			wantKind: ManagerNix,
		},
		{
			name:     "snap",
			exePath:  "/snap/mycli/current/bin/mycli",
			wantKind: ManagerSnap,
		},
		{
			name:     "flatpak",
			exePath:  "/app/bin/mycli",
			wantKind: ManagerFlatpak,
		},
		{
			name:         "apt via dpkg-query in /usr/bin",
			exePath:      "/usr/bin/mycli",
			cmdSuccess:   map[string]bool{"dpkg-query": true},
			wantKind:     ManagerAPT,
			wantCmdCalls: 1,
		},
		{
			name:         "rpm via rpm -qf in /usr/bin",
			exePath:      "/usr/bin/mycli",
			cmdSuccess:   map[string]bool{"rpm": true},
			wantKind:     ManagerRPM,
			wantCmdCalls: 2,
		},
		{
			name:     "scoop apps on windows",
			exePath:  `C:\Users\u\scoop\apps\mycli\current\mycli.exe`,
			goos:     "windows",
			wantKind: ManagerScoop,
		},
		{
			name:     "scoop shims on windows",
			exePath:  `C:\Users\u\scoop\shims\mycli.exe`,
			goos:     "windows",
			wantKind: ManagerScoop,
		},
		{
			name:     "winget packages on windows",
			exePath:  `C:\Users\u\AppData\Local\Microsoft\WinGet\Packages\Acme.MyCLI_1.0\mycli.exe`,
			goos:     "windows",
			wantKind: ManagerWinget,
		},
		{
			name:     "winget links on windows",
			exePath:  `C:\Users\u\AppData\Local\Microsoft\WinGet\Links\mycli.exe`,
			goos:     "windows",
			wantKind: ManagerWinget,
		},
		{
			name:          "mac app store direct bundle",
			exePath:       "/Applications/MyApp.app/Contents/MacOS/mycli",
			existingFiles: map[string]bool{"/Applications/MyApp.app/Contents/_MASReceipt/receipt": true},
			goos:          "darwin",
			wantKind:      ManagerMAS,
		},
		{
			name:          "symlinked CLI pointing into MAS .app bundle",
			exePath:       "/usr/local/bin/mycli",
			resolvedPath:  "/Applications/MyApp.app/Contents/MacOS/mycli",
			existingFiles: map[string]bool{"/Applications/MyApp.app/Contents/_MASReceipt/receipt": true},
			goos:          "darwin",
			wantKind:      ManagerMAS,
		},
		{
			name:         "symlinked CLI pointing into non-MAS .app bundle",
			exePath:      "/usr/local/bin/mycli",
			resolvedPath: "/Applications/MyApp.app/Contents/MacOS/mycli",
			goos:         "darwin",
			wantKind:     ManagerNone,
		},
		{
			name:     "microsoft store windowsapps",
			exePath:  `C:\Program Files\WindowsApps\Acme.MyApp_1.0.0_x64\mycli.exe`,
			goos:     "windows",
			wantKind: ManagerMSStore,
		},
		{
			name:     "macOS App Translocation",
			exePath:  "/var/folders/ab/cd/T/AppTranslocation/1234-5678/d/MyApp.app/Contents/MacOS/mycli",
			goos:     "darwin",
			wantKind: ManagerAppTranslocation,
		},
		{
			name:           "go install default ~/go/bin",
			exePath:        "/home/alice/go/bin/foo",
			homeDir:        "/home/alice",
			wantKind:       ManagerGoInstall,
			wantAllowForce: true,
		},
		{
			name:           "go install custom GOBIN",
			exePath:        "/opt/gobin/foo",
			envVars:        map[string]string{"GOBIN": "/opt/gobin"},
			homeDir:        "/home/alice",
			wantKind:       ManagerGoInstall,
			wantAllowForce: true,
		},
		{
			name:           "go install GOPATH/bin",
			exePath:        "/work/gopath/bin/foo",
			envVars:        map[string]string{"GOPATH": "/other:/work/gopath"},
			pathListSep:    ":",
			homeDir:        "/home/alice",
			wantKind:       ManagerGoInstall,
			wantAllowForce: true,
		},
		{
			name:         "unmanaged ~/.local/bin triggers zero subprocesses",
			exePath:      "/home/alice/.local/bin/foo",
			homeDir:      "/home/alice",
			wantKind:     ManagerNone,
			wantCmdCalls: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmdCalls := 0
			env := detectEnv{
				evalSymlinks: func(p string) (string, error) {
					if tc.resolvedPath != "" {
						return tc.resolvedPath, nil
					}
					return p, nil
				},
				stat: func(p string) (os.FileInfo, error) {
					if tc.existingFiles[p] {
						return fakeFileInfo{}, nil
					}
					return nil, os.ErrNotExist
				},
				getenv: func(k string) string {
					return tc.envVars[k]
				},
				homeDir: func() (string, error) {
					if tc.homeDir != "" {
						return tc.homeDir, nil
					}
					return "/home/testuser", nil
				},
				goos:        tc.goos,
				pathListSep: tc.pathListSep,
				runCmd: func(name string, args ...string) error {
					cmdCalls++
					if tc.cmdSuccess[name] {
						return nil
					}
					return errors.New("not owned")
				},
			}

			got := detectManager(tc.exePath, env)
			if got.Kind != tc.wantKind {
				t.Fatalf("Kind = %q, want %q (full=%+v)", got.Kind, tc.wantKind, got)
			}
			if got.AllowForce != tc.wantAllowForce {
				t.Fatalf("AllowForce = %t, want %t", got.AllowForce, tc.wantAllowForce)
			}
			if tc.wantKind != ManagerNone && got.UpgradeHint == "" {
				t.Errorf("expected non-empty UpgradeHint for %s", tc.wantKind)
			}
			if cmdCalls != tc.wantCmdCalls {
				t.Errorf("subprocess calls = %d, want %d", cmdCalls, tc.wantCmdCalls)
			}
		})
	}
}
