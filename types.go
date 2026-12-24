package molt

import (
	"context"
	"io"
	"time"
)

// Source fetches release metadata and opens release asset streams.
// Custom implementations (such as authenticated commercial APIs) plug in directly.
type Source interface {
	Latest(ctx context.Context, req CheckRequest) (*Release, error)
	Open(ctx context.Context, asset Asset) (io.ReadCloser, error)
}

// Applier checks target writability and installs a verified, staged update.
// BinaryApplier handles single-file executables; platform-specific installers
// (such as macOS .app bundles or Windows .msi installers) can implement Applier.
type Applier interface {
	CanApply(ctx context.Context, target Target) error
	Apply(ctx context.Context, staged StagedUpdate) error
}

// AssetKind describes the artifact role in a release.
type AssetKind string

const (
	AssetKindBinary   AssetKind = "binary"
	AssetKindArchive  AssetKind = "archive"
	AssetKindChecksum AssetKind = "checksum"
	AssetKindSig      AssetKind = "signature"
	AssetKindKeys     AssetKind = "signing-keys"
)

// AssetFormat describes how a downloadable binary artifact is packaged.
type AssetFormat string

const (
	AssetFormatRaw   AssetFormat = "raw"
	AssetFormatTarGz AssetFormat = "tar.gz"
	AssetFormatZip   AssetFormat = "zip"
)

// CheckRequest describes the current runtime environment when querying a Source.
type CheckRequest struct {
	Current       Version
	GOOS          string
	GOARCH        string
	Channel       string
	ETag          string
	TargetVersion string
}

// Release describes a single published release returned by a Source.
type Release struct {
	Version          Version   `json:"version"`
	Tag              string    `json:"tag,omitempty"`
	Notes            string    `json:"notes,omitempty"`
	URL              string    `json:"url,omitempty"`
	PublishedAt      time.Time `json:"published_at,omitzero"`
	Assets           []Asset   `json:"assets,omitempty"`
	ChecksumsAsset   *Asset    `json:"checksums_asset,omitempty"`
	SignatureAsset   *Asset    `json:"signature_asset,omitempty"`
	SigningKeysAsset *Asset    `json:"signing_keys_asset,omitempty"`
	UpgradeRequired  bool      `json:"upgrade_required,omitempty"`
	ETag             string    `json:"etag,omitempty"`
	NotModified      bool      `json:"not_modified,omitempty"`

	// ManifestBytes holds the exact raw manifest bytes when returned by ManifestSource,
	// allowing verification of a detached manifest.json.sig over the fetched payload.
	// A custom Source that fills ManifestBytes must take each Asset.SHA256 from those
	// same bytes; a digest from another document is not covered by the signature.
	ManifestBytes []byte `json:"-"`
}

// Asset describes a downloadable file attached to a Release.
type Asset struct {
	Name         string      `json:"name"`
	URL          string      `json:"url"`
	Size         int64       `json:"size,omitempty"`
	SHA256       string      `json:"sha256,omitempty"`
	OS           string      `json:"os,omitempty"`
	Arch         string      `json:"arch,omitempty"`
	Kind         AssetKind   `json:"kind,omitempty"`
	Format       AssetFormat `json:"format,omitempty"`
	SignatureURL string      `json:"signature_url,omitempty"`
}

// Target describes the currently installed executable being updated.
type Target struct {
	ExecutablePath string  `json:"executable_path"`
	ResolvedPath   string  `json:"resolved_path"`
	AppName        string  `json:"app_name"`
	CurrentVersion Version `json:"current_version"`
}

// StagedUpdate contains a verified, extracted update ready for Applier.Apply.
type StagedUpdate struct {
	Release  *Release
	Asset    Asset
	FilePath string
	Dir      string
	SHA256   string
	Target   Target
}

// CheckResult reports the outcome of checking for an update.
type CheckResult struct {
	Current           Version     `json:"current"`
	Latest            Version     `json:"latest"`
	UpdateAvailable   bool        `json:"update_available"`
	Downgrade         bool        `json:"downgrade,omitempty"`
	NotModified       bool        `json:"not_modified,omitempty"`
	Asset             *Asset      `json:"asset,omitempty"`
	ReleaseURL        string      `json:"release_url,omitempty"`
	ReleaseNotes      string      `json:"release_notes,omitempty"`
	ETag              string      `json:"etag,omitempty"`
	Manager           ManagerInfo `json:"manager"`
	UpgradeRequired   bool        `json:"upgrade_required,omitempty"`
	SignatureRequired bool        `json:"signature_required"`
	FromCache         bool        `json:"from_cache,omitempty"`
}

// Plan describes what Apply would execute without modifying disk state.
type Plan struct {
	Current           Version     `json:"current"`
	Target            Version     `json:"target"`
	UpdateAvailable   bool        `json:"update_available"`
	Downgrade         bool        `json:"downgrade,omitempty"`
	Asset             *Asset      `json:"asset,omitempty"`
	ExecutablePath    string      `json:"executable_path"`
	ResolvedPath      string      `json:"resolved_path"`
	Manager           ManagerInfo `json:"manager"`
	CanApply          bool        `json:"can_apply"`
	BlockedReason     string      `json:"blocked_reason,omitempty"`
	SignatureRequired bool        `json:"signature_required"`
	UpgradeRequired   bool        `json:"upgrade_required,omitempty"`
}

// ApplyResult reports the outcome of a completed update.
type ApplyResult struct {
	PreviousVersion   Version `json:"previous_version"`
	NewVersion        Version `json:"new_version"`
	Asset             Asset   `json:"asset"`
	SHA256            string  `json:"sha256"`
	SignatureVerified bool    `json:"signature_verified"`
	SigningKeyID      string  `json:"signing_key_id,omitempty"`
	ExecutablePath    string  `json:"executable_path"`
}
