//go:build darwin

package molt

import (
	"context"
	"os/exec"
)

func defaultAppBundleSupported() bool {
	return true
}

func defaultAppBundleRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}
