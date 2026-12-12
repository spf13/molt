//go:build !darwin

package molt

import "context"

func defaultAppBundleSupported() bool {
	return false
}

func defaultAppBundleRunner(_ context.Context, _ string, _ ...string) ([]byte, error) {
	return nil, ErrUnsupportedPlatform
}
