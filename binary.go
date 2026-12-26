package molt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// BinaryApplier atomically replaces a single executable binary on Unix and Windows.
// Its zero value is ready to use.
type BinaryApplier struct {
	BinaryName string

	// renameFn overrides os.Rename in unit tests for rollback verification.
	renameFn func(oldpath, newpath string) error
}

func (a *BinaryApplier) rename(oldpath, newpath string) error {
	if a != nil && a.renameFn != nil {
		return a.renameFn(oldpath, newpath)
	}
	return os.Rename(oldpath, newpath)
}

// CanApply verifies that the target executable's parent directory exists and is writable
// before any release artifact is downloaded.
func (a *BinaryApplier) CanApply(ctx context.Context, target Target) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dst := resolveTargetPath(target)
	if dst == "" {
		return fmt.Errorf("%w: empty target path", ErrTargetNotFound)
	}
	dir := filepath.Dir(dst)
	probe, err := os.CreateTemp(dir, ".molt-probe-*")
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrNotWritable, dir, err)
	}
	probeName := probe.Name()
	_ = probe.Close()
	_ = os.Remove(probeName)
	return nil
}

// Apply atomically replaces the target binary with staged.FilePath.
func (a *BinaryApplier) Apply(ctx context.Context, staged StagedUpdate) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dst := resolveTargetPath(staged.Target)
	if dst == "" {
		return fmt.Errorf("%w: empty target path", ErrTargetNotFound)
	}
	if staged.FilePath == "" {
		return fmt.Errorf("%w: empty staged file path", ErrTargetNotFound)
	}
	return a.applyPlatform(dst, staged.FilePath)
}

func resolveTargetPath(t Target) string {
	if strings.TrimSpace(t.ResolvedPath) != "" {
		return t.ResolvedPath
	}
	return strings.TrimSpace(t.ExecutablePath)
}

func desiredExecutableMode(dstPath string) os.FileMode {
	if info, err := os.Stat(dstPath); err == nil {
		mode := info.Mode().Perm()
		if mode&0o111 != 0 {
			return mode
		}
	}
	return 0o755
}

func copyToFile(dst *os.File, srcPath string) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()

	if _, err := io.Copy(dst, src); err != nil {
		return err
	}
	return dst.Sync()
}

// swapWithBackup performs the two-step rename replacement used on Windows (where
// a running executable cannot be unlinked directly, only renamed) and rolls back
// if the second rename fails.
func swapWithBackup(dstPath, stagedPath string, rename func(string, string) error) error {
	pid := os.Getpid()
	newPath := fmt.Sprintf("%s.new.%d", dstPath, pid)
	oldPath := fmt.Sprintf("%s.old.%d", dstPath, pid)

	mode := desiredExecutableMode(dstPath)
	f, err := os.OpenFile(newPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return fmt.Errorf("staging sibling binary %s: %w", newPath, err)
	}
	copyErr := copyToFile(f, stagedPath)
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(newPath)
		return fmt.Errorf("copying staged binary: %w", copyErr)
	}
	if closeErr != nil {
		_ = os.Remove(newPath)
		return fmt.Errorf("closing staged binary: %w", closeErr)
	}

	hadExisting := false
	if _, err := os.Stat(dstPath); err == nil {
		hadExisting = true
		_ = os.Remove(oldPath)
		if err := rename(dstPath, oldPath); err != nil {
			_ = os.Remove(newPath)
			return fmt.Errorf("moving existing binary aside: %w", err)
		}
	}

	if err := rename(newPath, dstPath); err != nil {
		_ = os.Remove(newPath)
		if hadExisting {
			if rbErr := rename(oldPath, dstPath); rbErr != nil {
				return fmt.Errorf("installing new binary (%w) and rollback failed (%v)", err, rbErr)
			}
		}
		return fmt.Errorf("installing new binary: %w", err)
	}

	// Best-effort removal of old binary; on Windows a running executable stays
	// locked until process exit and is cleaned up on next launch via CleanupOld.
	if hadExisting {
		_ = os.Remove(oldPath)
	}
	return nil
}

// CleanupOld removes stale "<exe>.old.<pid>" backup binaries (numeric suffix
// only) left behind after a previous Windows self-update. Active "<exe>.new.*"
// staging files and unrelated "<exe>.old.*" user files are never touched so
// concurrent updaters and user backups are not disrupted. Safe to call at
// startup on every platform.
func CleanupOld(exePath string) error {
	exePath = strings.TrimSpace(exePath)
	if exePath == "" {
		return nil
	}
	dir := filepath.Dir(exePath)
	base := filepath.Base(exePath)
	oldPrefix := base + ".old."

	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var errs []error
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if suffix, ok := strings.CutPrefix(name, oldPrefix); ok && isAllDigits(suffix) {
			if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}
