//go:build !windows

package molt

import (
	"fmt"
	"os"
	"path/filepath"
)

func (a *BinaryApplier) applyPlatform(dstPath, stagedPath string) error {
	dir := filepath.Dir(dstPath)
	mode := desiredExecutableMode(dstPath)

	tmp, err := os.CreateTemp(dir, ".molt-*")
	if err != nil {
		return fmt.Errorf("creating sibling temp file in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := copyToFile(tmp, stagedPath); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("writing sibling temp file: %w", err)
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("setting executable permissions: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing sibling temp file: %w", err)
	}

	if err := a.rename(tmpPath, dstPath); err != nil {
		return fmt.Errorf("replacing %s atomically: %w", dstPath, err)
	}
	cleanup = false
	return nil
}
