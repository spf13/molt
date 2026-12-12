//go:build !windows

package molt

import "context"

func defaultMSISupported() bool {
	return false
}

func defaultMSIVerifyRunner(_ context.Context, _ string, _ ...string) ([]byte, error) {
	return nil, ErrUnsupportedPlatform
}

func defaultMSIDetachRunner(_ context.Context, _, _ string, _ ...string) error {
	return ErrUnsupportedPlatform
}
