package molt

import (
	"errors"
	"fmt"
)

// Sentinel errors returned by molt operations. Always match with errors.Is.
var (
	// ErrNoPublicKeys is returned by New when neither PublicKeys nor RootKeys
	// are configured and InsecureSkipVerifySignature is false.
	ErrNoPublicKeys = errors.New("molt: no public keys or root keys configured")

	// ErrSignatureMissing is returned when a required detached signature is absent.
	ErrSignatureMissing = errors.New("molt: signature missing")

	// ErrSignatureInvalid is returned when a signature is malformed or fails verification.
	ErrSignatureInvalid = errors.New("molt: signature invalid")

	// ErrKeyUnknown is returned when a signature references an unknown key ID.
	ErrKeyUnknown = errors.New("molt: unknown signing key")

	// ErrKeyExpired is returned when a signing key is outside its validity window.
	ErrKeyExpired = errors.New("molt: signing key expired or not yet valid")

	// ErrKeyRevoked is returned when a signing key ID has been revoked.
	ErrKeyRevoked = errors.New("molt: signing key revoked")

	// ErrChecksumMismatch is returned when an asset's SHA-256 digest does not match.
	ErrChecksumMismatch = errors.New("molt: checksum mismatch")

	// ErrChecksumMissing is returned when an asset has no matching entry in checksums.
	ErrChecksumMissing = errors.New("molt: checksum entry missing for asset")

	// ErrAlreadyCurrent is returned when the target version equals the current version.
	ErrAlreadyCurrent = errors.New("molt: already on target version")

	// ErrDowngrade is returned when the target version is lower than the current version.
	ErrDowngrade = errors.New("molt: downgrade refused")

	// ErrVersionMismatch is returned when the source offers a release other than
	// the version pinned in Config.TargetVersion.
	ErrVersionMismatch = errors.New("molt: release version differs from the pinned target version")

	// ErrManagedInstall is returned when the executable is managed by an external package manager.
	ErrManagedInstall = errors.New("molt: installation is managed by an external package manager")

	// ErrInsecureURL is returned when an http:// URL is used without AllowInsecureHTTP.
	ErrInsecureURL = errors.New("molt: insecure HTTP URL refused")

	// ErrNoMatchingAsset is returned when no release asset matches the target OS and architecture.
	ErrNoMatchingAsset = errors.New("molt: no matching release asset")

	// ErrDownloadTooLarge is returned when a download exceeds MaxDownloadBytes.
	ErrDownloadTooLarge = errors.New("molt: download exceeds maximum allowed size")

	// ErrExtractTooLarge is returned when archive extraction exceeds MaxExtractBytes.
	ErrExtractTooLarge = errors.New("molt: extracted content exceeds maximum allowed size")

	// ErrUnsafeArchivePath is returned when an archive contains path traversal,
	// absolute paths, or escaping symlinks.
	ErrUnsafeArchivePath = errors.New("molt: unsafe archive path")

	// ErrNotWritable is returned when the target location cannot be written.
	ErrNotWritable = errors.New("molt: target path is not writable")

	// ErrTargetNotFound is returned when the target binary cannot be located in an archive or on disk.
	ErrTargetNotFound = errors.New("molt: target executable not found")

	// ErrLocked is returned when another update process already holds the update lock.
	ErrLocked = errors.New("molt: update already in progress")

	// ErrInvalidVersion is returned when a version string does not conform to SemVer 2.0.
	ErrInvalidVersion = errors.New("molt: invalid semantic version")

	// ErrUnsupportedPlatform is returned when an Applier is invoked on an
	// operating system it does not support.
	ErrUnsupportedPlatform = errors.New("molt: unsupported platform for this applier")

	// ErrAppTranslocated is returned when a macOS .app bundle is running from
	// an App Translocation path and must be moved to /Applications before updating.
	ErrAppTranslocated = errors.New("molt: application is running from App Translocation")

	// ErrRelaunchFailed is returned after an update was applied successfully when
	// relaunching the application failed; the new version is installed.
	ErrRelaunchFailed = errors.New("molt: update applied but relaunch failed")

	// ErrBusy is returned when an application reports active work via BusyCheck
	// and refuses an in-place update.
	ErrBusy = errors.New("molt: application is busy")

	// ErrCodeSignInvalid is returned when macOS codesign, Team ID requirement, or
	// Gatekeeper verification fails.
	ErrCodeSignInvalid = errors.New("molt: code signature verification failed")

	// ErrAuthenticodeInvalid is returned when Windows Authenticode verification
	// fails or expected signer identity is not configured.
	ErrAuthenticodeInvalid = errors.New("molt: Authenticode signature verification failed")
)

// ManagedInstallError wraps ErrManagedInstall with details about the detected
// package manager and how the user should upgrade instead.
type ManagedInstallError struct {
	Manager ManagerInfo
}

func (e *ManagedInstallError) Error() string {
	if e.Manager.UpgradeHint != "" {
		return fmt.Sprintf("managed by %s; %s", e.Manager.Name, e.Manager.UpgradeHint)
	}
	return fmt.Sprintf("managed by %s; upgrade using your package manager", e.Manager.Name)
}

func (e *ManagedInstallError) Unwrap() error {
	return ErrManagedInstall
}
