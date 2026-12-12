//go:build windows

package molt

func (a *BinaryApplier) applyPlatform(dstPath, stagedPath string) error {
	return swapWithBackup(dstPath, stagedPath, a.rename)
}
