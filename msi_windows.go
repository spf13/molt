//go:build windows

package molt

import (
	"context"
	"os/exec"
	"syscall"
)

const (
	winCreateBreakawayFromJob = 0x01000000
	winDetachedProcess        = 0x00000008
)

func defaultMSISupported() bool {
	return true
}

func defaultMSIVerifyRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.CombinedOutput()
}

func defaultMSIDetachRunner(ctx context.Context, dir, name string, args ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: winCreateBreakawayFromJob | winDetachedProcess,
		HideWindow:    true,
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = cmd.Process.Release()
	return nil
}
