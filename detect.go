package molt

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// ManagerKind identifies an external package manager or install environment.
type ManagerKind string

const (
	ManagerNone             ManagerKind = ""
	ManagerHomebrew         ManagerKind = "homebrew"
	ManagerNix              ManagerKind = "nix"
	ManagerSnap             ManagerKind = "snap"
	ManagerFlatpak          ManagerKind = "flatpak"
	ManagerAPT              ManagerKind = "apt"
	ManagerRPM              ManagerKind = "rpm"
	ManagerScoop            ManagerKind = "scoop"
	ManagerWinget           ManagerKind = "winget"
	ManagerMAS              ManagerKind = "mas"
	ManagerMSStore          ManagerKind = "msstore"
	ManagerAppTranslocation ManagerKind = "app-translocation"
	ManagerGoInstall        ManagerKind = "go-install"
)

// ManagerInfo describes a detected package manager and whether --force may override it.
type ManagerInfo struct {
	Kind        ManagerKind `json:"kind"`
	Name        string      `json:"name,omitempty"`
	UpgradeHint string      `json:"upgrade_hint,omitempty"`
	AllowForce  bool        `json:"allow_force,omitempty"`
}

// IsManaged reports whether the executable is owned by an external manager.
func (m ManagerInfo) IsManaged() bool {
	return m.Kind != ManagerNone
}

type detectEnv struct {
	evalSymlinks func(string) (string, error)
	stat         func(string) (os.FileInfo, error)
	getenv       func(string) string
	homeDir      func() (string, error)
	goos         string
	pathListSep  string
	runCmd       func(name string, args ...string) error
}

func defaultDetectEnv() detectEnv {
	return detectEnv{
		evalSymlinks: filepath.EvalSymlinks,
		stat:         os.Stat,
		getenv:       os.Getenv,
		homeDir:      os.UserHomeDir,
		goos:         runtime.GOOS,
		pathListSep:  string(os.PathListSeparator),
		runCmd: func(name string, args ...string) error {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			return exec.CommandContext(ctx, name, args...).Run()
		},
	}
}

// DetectManager inspects exePath and its symlink-resolved target to determine
// whether the installation is managed by an external package manager.
func DetectManager(exePath string) ManagerInfo {
	return detectManager(exePath, defaultDetectEnv())
}

func detectManager(exePath string, env detectEnv) ManagerInfo {
	raw := strings.TrimSpace(exePath)
	if raw == "" {
		return ManagerInfo{Kind: ManagerNone}
	}

	resolved := raw
	if env.evalSymlinks != nil {
		if r, err := env.evalSymlinks(raw); err == nil && r != "" {
			resolved = r
		}
	}

	// Evaluate resolved path first, then raw path, so symlinks like
	// /usr/local/bin/app -> /opt/homebrew/Cellar/... or -> /Applications/App.app/...
	// are accurately attributed.
	candidates := []string{resolved}
	if resolved != raw {
		candidates = append(candidates, raw)
	}

	for _, p := range candidates {
		if info := detectByPath(p, env); info.IsManaged() {
			return info
		}
	}

	// Only probe dpkg/rpm when the resolved binary lives in /usr/bin or /usr/sbin
	// so user-local binaries (e.g. ~/.local/bin) incur zero subprocess cost.
	normResolved := normalizeSlash(resolved)
	if strings.HasPrefix(normResolved, "/usr/bin/") || strings.HasPrefix(normResolved, "/usr/sbin/") {
		if env.runCmd != nil {
			if err := env.runCmd("dpkg-query", "-S", resolved); err == nil {
				return ManagerInfo{
					Kind:        ManagerAPT,
					Name:        "APT (dpkg)",
					UpgradeHint: "Upgrade using: sudo apt update && sudo apt upgrade",
				}
			}
			if err := env.runCmd("rpm", "-qf", resolved); err == nil {
				return ManagerInfo{
					Kind:        ManagerRPM,
					Name:        "RPM",
					UpgradeHint: "Upgrade using your system package manager (dnf/yum/zypper)",
				}
			}
		}
	}

	// Check Go install locations last; AllowForce is true because go install has no package DB.
	for _, p := range candidates {
		if isGoInstallPath(p, env) {
			return ManagerInfo{
				Kind:        ManagerGoInstall,
				Name:        "go install",
				UpgradeHint: "Run: go install <module>@latest (or pass --force to overwrite)",
				AllowForce:  true,
			}
		}
	}

	return ManagerInfo{Kind: ManagerNone}
}

func detectByPath(p string, env detectEnv) ManagerInfo {
	norm := normalizeSlash(p)
	lower := strings.ToLower(norm)

	// macOS App Translocation
	if strings.Contains(lower, "/apptranslocation/") {
		return ManagerInfo{
			Kind:        ManagerAppTranslocation,
			Name:        "macOS App Translocation",
			UpgradeHint: "Move the application to /Applications before updating",
		}
	}

	// Mac App Store receipt inside .app bundle
	if appRoot, ok := extractAppBundleRoot(norm); ok && env.stat != nil {
		receipt := appRoot + "/Contents/_MASReceipt/receipt"
		if _, err := env.stat(receipt); err == nil {
			return ManagerInfo{
				Kind:        ManagerMAS,
				Name:        "Mac App Store",
				UpgradeHint: "Upgrade through the Mac App Store",
			}
		}
	}

	// Homebrew (macOS & Linuxbrew)
	if strings.Contains(norm, "/Cellar/") ||
		strings.Contains(norm, "/Caskroom/") ||
		strings.HasPrefix(norm, "/opt/homebrew/") ||
		strings.HasPrefix(norm, "/home/linuxbrew/.linuxbrew/") {
		return ManagerInfo{
			Kind:        ManagerHomebrew,
			Name:        "Homebrew",
			UpgradeHint: "Upgrade using: brew upgrade",
		}
	}

	// Nix
	if strings.HasPrefix(norm, "/nix/store/") || strings.Contains(norm, "/nix/store/") {
		return ManagerInfo{
			Kind:        ManagerNix,
			Name:        "Nix",
			UpgradeHint: "Upgrade using your Nix profile or flake",
		}
	}

	// Snap
	if strings.HasPrefix(norm, "/snap/") {
		return ManagerInfo{
			Kind:        ManagerSnap,
			Name:        "Snap",
			UpgradeHint: "Upgrade using: snap refresh",
		}
	}

	// Flatpak
	if strings.HasPrefix(norm, "/app/") {
		return ManagerInfo{
			Kind:        ManagerFlatpak,
			Name:        "Flatpak",
			UpgradeHint: "Upgrade using: flatpak update",
		}
	}

	// Scoop (Windows)
	if strings.Contains(lower, "/scoop/apps/") || strings.Contains(lower, "/scoop/shims/") {
		return ManagerInfo{
			Kind:        ManagerScoop,
			Name:        "Scoop",
			UpgradeHint: "Upgrade using: scoop update",
		}
	}

	// Winget (Windows)
	if strings.Contains(lower, "/microsoft/winget/packages/") || strings.Contains(lower, "/microsoft/winget/links/") {
		return ManagerInfo{
			Kind:        ManagerWinget,
			Name:        "Winget",
			UpgradeHint: "Upgrade using: winget upgrade",
		}
	}

	// Microsoft Store (Windows)
	if strings.Contains(lower, "/windowsapps/") {
		return ManagerInfo{
			Kind:        ManagerMSStore,
			Name:        "Microsoft Store",
			UpgradeHint: "Upgrade through the Microsoft Store",
		}
	}

	return ManagerInfo{Kind: ManagerNone}
}

func extractAppBundleRoot(normPath string) (string, bool) {
	lower := strings.ToLower(normPath)
	idx := strings.Index(lower, ".app/contents/")
	if idx < 0 {
		return "", false
	}
	return normPath[:idx+4], true
}

func isGoInstallPath(p string, env detectEnv) bool {
	dir := normalizeDir(p)
	if dir == "" {
		return false
	}

	var goBins []string
	if env.getenv != nil {
		if gobin := strings.TrimSpace(env.getenv("GOBIN")); gobin != "" {
			goBins = append(goBins, normalizePath(gobin))
		}
		if gopath := strings.TrimSpace(env.getenv("GOPATH")); gopath != "" {
			sep := env.pathListSep
			if sep == "" {
				sep = string(os.PathListSeparator)
			}
			for _, entry := range strings.Split(gopath, sep) {
				entry = strings.TrimSpace(entry)
				if entry != "" {
					goBins = append(goBins, strings.TrimRight(normalizePath(entry), "/")+"/bin")
				}
			}
		}
	}
	if env.homeDir != nil {
		if home, err := env.homeDir(); err == nil && home != "" {
			goBins = append(goBins, strings.TrimRight(normalizePath(home), "/")+"/go/bin")
		}
	}

	for _, b := range goBins {
		if b == "" {
			continue
		}
		if env.goos == "windows" {
			if strings.EqualFold(dir, b) {
				return true
			}
		} else if dir == b {
			return true
		}
	}
	return false
}

func normalizeSlash(p string) string {
	return strings.ReplaceAll(p, "\\", "/")
}

func normalizePath(p string) string {
	n := normalizeSlash(strings.TrimSpace(p))
	for strings.Contains(n, "//") {
		n = strings.ReplaceAll(n, "//", "/")
	}
	if len(n) > 1 {
		n = strings.TrimRight(n, "/")
	}
	return n
}

func normalizeDir(p string) string {
	n := normalizePath(p)
	idx := strings.LastIndex(n, "/")
	if idx <= 0 {
		return ""
	}
	return n[:idx]
}
