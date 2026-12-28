package molt

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// AppBundleApplier atomically replaces a macOS .app bundle (including any
// bundled companion CLI symlinked into PATH) using ditto extraction, fail-closed
// codesign/TeamID/Gatekeeper verification, coordinated GUI stop/relaunch, and
// two-step atomic rename with automatic rollback.
type AppBundleApplier struct {
	// AppPath is the target .app bundle path (for example "/Applications/MyApp.app").
	// When empty, it is derived from Target.ResolvedPath or Target.ExecutablePath.
	AppPath string

	// TeamID is the 10-character Apple Developer Team ID ([A-Za-z0-9]{10}) pinned
	// in the codesign designated requirement check. Required unless
	// InsecureSkipCodeSign is explicitly true.
	TeamID string

	// InsecureSkipCodeSign disables codesign and Gatekeeper verification.
	// Intended ONLY for tests; never enable in production.
	InsecureSkipCodeSign bool

	// SkipGatekeeperAssess skips `spctl --assess --type execute` while still
	// enforcing strict codesign and TeamID checks. Defaults to false (fail-closed).
	SkipGatekeeperAssess bool

	// LockPath is an optional cross-process lock file shared between the GUI app
	// and its bundled companion CLI so concurrent updates cannot race.
	LockPath string

	// BusyCheck is an optional hook checked before staging or quitting a running
	// app so a CLI-triggered update refuses to interrupt active GUI work.
	// Any non-nil error aborts Apply cleanly with ErrBusy.
	BusyCheck func(ctx context.Context) error

	// StopRunning is an optional hook invoked after signature verification succeeds
	// and immediately before the atomic swap to gracefully quit a running GUI app.
	// If wasRunning is true, the updated .app is relaunched via `open -n`.
	StopRunning func(ctx context.Context) (wasRunning bool, err error)

	// Relaunch forces relaunching the updated .app via `open -n <targetApp>`
	// after a successful swap even when StopRunning is nil or returned false.
	Relaunch bool

	// OnNotWritable is an optional fallback invoked when the target parent directory
	// (e.g. /Applications) is not writable. When nil and the staged artifact is a
	// .dmg, Apply opens the verified .dmg in Finder via `open`; otherwise it returns
	// ErrNotWritable cleanly without mutating the installed bundle.
	OnNotWritable func(ctx context.Context, staged StagedUpdate) error

	// AllowDMGFallback lets CanApply succeed when the target parent directory is
	// not writable so Updater can download and verify a .dmg before Apply opens it.
	AllowDMGFallback bool

	// Test seams (unexported; nil uses platform defaults).
	runner     func(ctx context.Context, name string, args ...string) ([]byte, error)
	renameFn   func(oldpath, newpath string) error
	writableFn func(dir string) error
	pidFn      func() int
}

func (a *AppBundleApplier) expectsRawArtifact() bool { return true }

func (a *AppBundleApplier) matchAsset(assets []Asset, goos, goarch, binaryName string, target Target) (Asset, error) {
	preferDMG := false
	if a.AllowDMGFallback || a.OnNotWritable != nil {
		if targetApp, err := a.resolveAppPath(target); err == nil {
			if a.checkWritable(filepath.Dir(targetApp)) != nil {
				preferDMG = true
			}
		}
	}
	if preferDMG {
		if dmg, ok := matchDMGAsset(assets, goos, goarch, binaryName); ok {
			return dmg, nil
		}
	}
	if asset, err := MatchAsset(assets, goos, goarch, binaryName); err == nil {
		return asset, nil
	}
	if dmg, ok := matchDMGAsset(assets, goos, goarch, binaryName); ok {
		return dmg, nil
	}
	return Asset{}, fmt.Errorf("%w: os=%s arch=%s", ErrNoMatchingAsset, goos, goarch)
}

func matchDMGAsset(assets []Asset, goos, goarch, binaryName string) (Asset, bool) {
	goos = strings.ToLower(strings.TrimSpace(goos))
	goarch = strings.ToLower(strings.TrimSpace(goarch))
	binLower := strings.ToLower(strings.TrimSpace(binaryName))
	var best Asset
	bestScore := -1
	for _, cand := range assets {
		if cand.Kind == AssetKindChecksum || cand.Kind == AssetKindSig || cand.Kind == AssetKindKeys {
			continue
		}
		lower := strings.ToLower(cand.Name)
		if !strings.HasSuffix(lower, ".dmg") {
			continue
		}
		c := cand
		tokens := tokenizeAssetName(strings.TrimSuffix(lower, ".dmg"))
		if c.OS == "" {
			c.OS = detectOSFromTokens(tokens)
		}
		if c.Arch == "" {
			c.Arch = detectArchFromTokens(tokens)
		}
		if c.OS != "" && c.OS != goos {
			continue
		}
		score := 0
		switch c.Arch {
		case goarch:
			score += 100
		case "universal", "":
			score += 60
		default:
			continue
		}
		if binLower != "" && strings.Contains(lower, binLower) {
			score += 10
		}
		if score > bestScore {
			bestScore = score
			best = c
		}
	}
	return best, bestScore >= 0
}

func (a *AppBundleApplier) isSupported() bool {
	return defaultAppBundleSupported() || a.runner != nil
}

func (a *AppBundleApplier) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if a.runner != nil {
		return a.runner(ctx, name, args...)
	}
	if !defaultAppBundleSupported() {
		return nil, ErrUnsupportedPlatform
	}
	return defaultAppBundleRunner(ctx, name, args...)
}

func (a *AppBundleApplier) rename(oldpath, newpath string) error {
	if a.renameFn != nil {
		return a.renameFn(oldpath, newpath)
	}
	return os.Rename(oldpath, newpath)
}

func (a *AppBundleApplier) checkWritable(dir string) error {
	if a.writableFn != nil {
		return a.writableFn(dir)
	}
	return checkDirWritable(dir)
}

func (a *AppBundleApplier) pid() int {
	if a.pidFn != nil {
		return a.pidFn()
	}
	return os.Getpid()
}

// recoverSiblings cleans up staging, extraction, and backup siblings left by a
// crashed update. If targetApp is missing and exactly one .<app>.old.* backup
// remains, that backup is restored to targetApp before any staging begins. If
// targetApp is missing and several backups exist, it returns an error and
// preserves every backup instead of guessing which one is current.
// Callers hold the app's update lock, and every sibling handled here is
// app-scoped by appBase, so another molt app in the same directory never
// collides with this one.
func (a *AppBundleApplier) recoverSiblings(parentDir, targetApp string) error {
	appBase := filepath.Base(targetApp)
	oldPrefix := "." + appBase + ".old."
	newPrefix := "." + appBase + ".new."
	extractPrefix := "." + appBase + ".extract-"
	entries, err := os.ReadDir(parentDir)
	if err != nil {
		return fmt.Errorf("scanning %s for stale update siblings: %w", parentDir, err)
	}
	_, statErr := os.Lstat(targetApp)
	targetMissing := errors.Is(statErr, os.ErrNotExist)
	if statErr != nil && !targetMissing {
		return fmt.Errorf("checking %s for recovery: %w", targetApp, statErr)
	}
	if targetMissing {
		var backups []string
		for _, entry := range entries {
			if suffix, ok := strings.CutPrefix(entry.Name(), oldPrefix); ok && isAllDigits(suffix) {
				backups = append(backups, filepath.Join(parentDir, entry.Name()))
			}
		}
		switch len(backups) {
		case 1:
			if err := os.Rename(backups[0], targetApp); err != nil {
				return fmt.Errorf("restoring previous app bundle %s: %w", backups[0], err)
			}
			targetMissing = false
		case 0:
		default:
			return fmt.Errorf("recovering %s: %d backup bundles found (%s); refusing to restore or delete any", targetApp, len(backups), strings.Join(backups, ", "))
		}
	}
	for _, entry := range entries {
		name := entry.Name()
		oldSuffix, isOld := strings.CutPrefix(name, oldPrefix)
		newSuffix, isNew := strings.CutPrefix(name, newPrefix)
		if (isOld && !targetMissing && isAllDigits(oldSuffix)) || (isNew && isAllDigits(newSuffix)) || strings.HasPrefix(name, extractPrefix) {
			_ = os.RemoveAll(filepath.Join(parentDir, name))
		}
	}
	return nil
}

// CanApply verifies platform support, rejects macOS App Translocation before any
// download, checks target parent directory writability, and validates TeamID.
func (a *AppBundleApplier) CanApply(ctx context.Context, target Target) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !a.isSupported() {
		return ErrUnsupportedPlatform
	}
	if err := a.checkTranslocation(target); err != nil {
		return err
	}
	targetApp, err := a.resolveAppPath(target)
	if err != nil {
		return err
	}
	parentDir := filepath.Dir(targetApp)
	if err := a.checkWritable(parentDir); err != nil {
		if a.OnNotWritable == nil && !a.AllowDMGFallback {
			return fmt.Errorf("%w: %s: %v", ErrNotWritable, parentDir, err)
		}
	}
	if !a.InsecureSkipCodeSign {
		if err := validateAppleTeamID(a.TeamID); err != nil {
			return err
		}
	}
	return nil
}

// Apply stages, verifies, and atomically swaps a signed macOS .app bundle.
func (a *AppBundleApplier) Apply(ctx context.Context, staged StagedUpdate) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !a.isSupported() {
		return ErrUnsupportedPlatform
	}
	if err := a.checkTranslocation(staged.Target); err != nil {
		return err
	}
	targetApp, err := a.resolveAppPath(staged.Target)
	if err != nil {
		return err
	}
	if strings.TrimSpace(staged.FilePath) == "" {
		return fmt.Errorf("%w: empty staged artifact path", ErrTargetNotFound)
	}

	lockPath := strings.TrimSpace(a.LockPath)
	if lockPath != "" && !hasHeldLock(ctx, lockPath) {
		unlock, err := Lock(lockPath)
		if err != nil {
			return err
		}
		defer func() { _ = unlock() }()
	}

	if a.BusyCheck != nil {
		if err := a.BusyCheck(ctx); err != nil {
			return wrapBusyError(err)
		}
	}

	parentDir := filepath.Dir(targetApp)
	if writeErr := a.checkWritable(parentDir); writeErr != nil {
		if a.OnNotWritable != nil {
			return a.OnNotWritable(ctx, staged)
		}
		if strings.HasSuffix(strings.ToLower(staged.FilePath), ".dmg") {
			openPath := staged.FilePath
			// When invoked via Updater.Apply, staged.Dir is removed on return; copy the
			// verified .dmg to a persistent temp file so Finder can mount it cleanly.
			if staged.Dir != "" && filepath.Clean(filepath.Dir(staged.FilePath)) == filepath.Clean(staged.Dir) {
				if persistDir, err := os.MkdirTemp("", "molt-dmg-*"); err == nil {
					dst := filepath.Join(persistDir, sanitizeBaseName(staged.FilePath))
					if copyErr := copyRegularFile(staged.FilePath, dst, 0o600); copyErr == nil {
						openPath = dst
					} else {
						_ = os.RemoveAll(persistDir)
					}
				}
			}
			out, err := a.run(ctx, "open", openPath)
			if err != nil {
				return fmt.Errorf("opening fallback dmg %s: %w (%s)", openPath, err, strings.TrimSpace(string(out)))
			}
			return nil
		}
		return fmt.Errorf("%w: %s: %v", ErrNotWritable, parentDir, writeErr)
	}

	if !a.InsecureSkipCodeSign {
		if err := validateAppleTeamID(a.TeamID); err != nil {
			return err
		}
	}

	// Sibling recovery deletes/restores entries another updater could own, so it
	// is only safe while holding the cross-process update lock.
	if lockPath != "" {
		if err := a.recoverSiblings(parentDir, targetApp); err != nil {
			return err
		}
	}

	if _, err := os.Stat(staged.FilePath); err != nil {
		return fmt.Errorf("%w: staged artifact %s: %v", ErrTargetNotFound, staged.FilePath, err)
	}

	// Stage extraction inside parentDir so moving into .<App>.app.new.<pid> is same-filesystem.
	extractTmpDir, err := os.MkdirTemp(parentDir, "."+filepath.Base(targetApp)+".extract-*")
	if err != nil {
		return fmt.Errorf("creating app extraction dir in %s: %w", parentDir, err)
	}
	defer func() { _ = os.RemoveAll(extractTmpDir) }()

	if out, err := a.run(ctx, "ditto", "-x", "-k", staged.FilePath, extractTmpDir); err != nil {
		return fmt.Errorf("extracting app bundle with ditto: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	extractedApp, err := findSingleAppBundle(extractTmpDir)
	if err != nil {
		return err
	}

	pid := a.pid()
	appBase := filepath.Base(targetApp)
	stagedApp := filepath.Join(parentDir, fmt.Sprintf(".%s.new.%d", appBase, pid))
	oldApp := filepath.Join(parentDir, fmt.Sprintf(".%s.old.%d", appBase, pid))

	_ = os.RemoveAll(stagedApp)
	if err := os.Rename(extractedApp, stagedApp); err != nil {
		return fmt.Errorf("staging app bundle at %s: %w", stagedApp, err)
	}
	cleanupStaged := true
	defer func() {
		if cleanupStaged {
			_ = os.RemoveAll(stagedApp)
		}
	}()
	_ = os.RemoveAll(extractTmpDir)

	if !a.InsecureSkipCodeSign {
		if err := a.verifyCodeSign(ctx, stagedApp); err != nil {
			return err
		}
	}

	var wasRunning bool
	if a.StopRunning != nil {
		wasRunning, err = a.StopRunning(ctx)
		if err != nil {
			return fmt.Errorf("stopping running application: %w", err)
		}
	}

	_ = os.RemoveAll(oldApp)
	hadExisting := false
	if _, err := os.Lstat(targetApp); err == nil {
		hadExisting = true
		if err := a.rename(targetApp, oldApp); err != nil {
			return fmt.Errorf("moving existing app bundle aside: %w", err)
		}
	}

	if err := a.rename(stagedApp, targetApp); err != nil {
		if hadExisting {
			if rbErr := a.rename(oldApp, targetApp); rbErr != nil {
				return fmt.Errorf("swapping new app bundle (%w) and rollback failed (%v)", err, rbErr)
			}
		}
		return fmt.Errorf("swapping new app bundle: %w", err)
	}
	cleanupStaged = false

	if hadExisting {
		_ = os.RemoveAll(oldApp)
	}

	if wasRunning || a.Relaunch {
		if out, err := a.run(ctx, "open", "-n", targetApp); err != nil {
			return fmt.Errorf("%w: relaunching %s: %w (%s)", ErrRelaunchFailed, targetApp, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func (a *AppBundleApplier) verifyCodeSign(ctx context.Context, stagedApp string) error {
	if out, err := a.run(ctx, "codesign", "--verify", "--deep", "--strict", "--verbose=2", stagedApp); err != nil {
		return fmt.Errorf("%w: codesign strict verify failed: %v (%s)", ErrCodeSignInvalid, err, strings.TrimSpace(string(out)))
	}

	req := fmt.Sprintf(`=anchor apple generic and certificate leaf[subject.OU] = "%s"`, a.TeamID)
	if out, err := a.run(ctx, "codesign", "--verify", "-R", req, stagedApp); err != nil {
		return fmt.Errorf("%w: codesign TeamID %s verification failed: %v (%s)", ErrCodeSignInvalid, a.TeamID, err, strings.TrimSpace(string(out)))
	}

	if !a.SkipGatekeeperAssess {
		if out, err := a.run(ctx, "spctl", "--assess", "--type", "execute", stagedApp); err != nil {
			return fmt.Errorf("%w: Gatekeeper assessment failed: %v (%s)", ErrCodeSignInvalid, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func (a *AppBundleApplier) checkTranslocation(target Target) error {
	candidates := []string{a.AppPath, target.ResolvedPath, target.ExecutablePath}
	for _, p := range candidates {
		norm := normalizeSlash(strings.TrimSpace(p))
		if norm == "" {
			continue
		}
		if strings.Contains(strings.ToLower(norm), "/apptranslocation/") {
			name := appDisplayName(a.AppPath, target)
			return fmt.Errorf("%w: move %s to /Applications before updating", ErrAppTranslocated, name)
		}
	}
	return nil
}

func (a *AppBundleApplier) resolveAppPath(target Target) (string, error) {
	if p := strings.TrimSpace(a.AppPath); p != "" {
		cleaned := filepath.Clean(p)
		if !strings.HasSuffix(strings.ToLower(cleaned), ".app") || cleaned == "/" {
			return "", fmt.Errorf("%w: AppPath %q is not a .app bundle", ErrTargetNotFound, a.AppPath)
		}
		return cleaned, nil
	}
	for _, raw := range []string{target.ResolvedPath, target.ExecutablePath} {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		norm := normalizeSlash(raw)
		if root, ok := extractAppBundleRoot(norm); ok {
			return filepath.Clean(filepath.FromSlash(root)), nil
		}
		cleaned := filepath.Clean(raw)
		if strings.HasSuffix(strings.ToLower(cleaned), ".app") {
			return cleaned, nil
		}
	}
	return "", fmt.Errorf("%w: could not resolve .app bundle path from target", ErrTargetNotFound)
}

func appDisplayName(appPath string, target Target) string {
	for _, raw := range []string{appPath, target.ResolvedPath, target.ExecutablePath} {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		norm := normalizeSlash(raw)
		if root, ok := extractAppBundleRoot(norm); ok {
			return filepath.Base(filepath.FromSlash(root))
		}
		base := filepath.Base(raw)
		if strings.HasSuffix(strings.ToLower(base), ".app") {
			return base
		}
	}
	if name := strings.TrimSpace(target.AppName); name != "" {
		if strings.HasSuffix(strings.ToLower(name), ".app") {
			return name
		}
		return name + ".app"
	}
	return "App.app"
}

// validateAppleTeamID requires a strict 10-character ASCII alphanumeric Apple
// Developer Team ID ([A-Za-z0-9]{10}) to prevent requirement-string injection.
func validateAppleTeamID(teamID string) error {
	if len(teamID) != 10 {
		return fmt.Errorf("%w: TeamID %q must be exactly 10 alphanumeric characters", ErrCodeSignInvalid, teamID)
	}
	for i := 0; i < len(teamID); i++ {
		c := teamID[i]
		isDigit := c >= '0' && c <= '9'
		isUpper := c >= 'A' && c <= 'Z'
		isLower := c >= 'a' && c <= 'z'
		if !isDigit && !isUpper && !isLower {
			return fmt.Errorf("%w: TeamID %q contains invalid character %q", ErrCodeSignInvalid, teamID, c)
		}
	}
	return nil
}

func findSingleAppBundle(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", fmt.Errorf("reading extracted app directory: %w", err)
	}
	var matches []string
	for _, entry := range entries {
		name := entry.Name()
		if name == "__MACOSX" {
			continue
		}
		if strings.HasSuffix(strings.ToLower(name), ".app") {
			if entry.Type()&os.ModeSymlink != 0 {
				return "", fmt.Errorf("%w: extracted .app bundle %q is a symlink", ErrUnsafeArchivePath, name)
			}
			if !entry.IsDir() {
				continue
			}
			matches = append(matches, filepath.Join(dir, name))
		}
	}
	if len(matches) == 0 {
		return "", fmt.Errorf("%w: no .app bundle found in archive", ErrTargetNotFound)
	}
	if len(matches) > 1 {
		return "", fmt.Errorf("%w: expected 1 .app bundle in archive, found %d", ErrUnsafeArchivePath, len(matches))
	}
	return matches[0], nil
}

func checkDirWritable(dir string) error {
	probe, err := os.CreateTemp(dir, ".molt-probe-*")
	if err != nil {
		return err
	}
	name := probe.Name()
	_ = probe.Close()
	_ = os.Remove(name)
	return nil
}

func wrapBusyError(err error) error {
	if errors.Is(err, ErrBusy) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrBusy, err)
}
