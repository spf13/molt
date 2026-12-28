package molt

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Config configures an Updater.
type Config struct {
	AppName        string
	CurrentVersion string
	Source         Source
	Applier        Applier

	// Tier 1 embedded Ed25519 public keys (supports multiple keys for overlap rotation).
	// PublicKeys are ignored when RootKeys are set.
	PublicKeys []PublicKey
	// Tier 2 offline root Ed25519 public keys used to verify signing-keys.json.sig.
	// When set, a root-signed signing-keys.json is required and is the only
	// authority for release signing keys; PublicKeys are ignored.
	RootKeys []PublicKey
	// RevokedKIDs are key IDs this build refuses whatever the host serves:
	// Verify refuses any release signature whose kid is listed, with or without
	// RootKeys set, and VerifySigningKeys refuses a key-list signature made by a
	// listed root key. PublicKeys-only apps can also revoke by removing the key
	// from PublicKeys. Entries must not be empty or padded with spaces; New
	// validates them, Verify does not.
	RevokedKIDs []string
	// InsecureSkipVerifySignature must be explicitly true to allow empty PublicKeys & RootKeys.
	InsecureSkipVerifySignature bool

	// AllowInsecureHTTP allows http:// URLs (defaults to false: HTTPS only).
	AllowInsecureHTTP bool
	// AllowDowngrade permits installing a version equal to or older than CurrentVersion.
	AllowDowngrade bool
	// AllowGoInstallOverride permits self-overwriting a binary in $GOBIN/$GOPATH/bin/~/go/bin.
	// Package-database managers (Homebrew, Nix, Snap, Flatpak, APT, RPM, Scoop, Winget, MAS, MSStore)
	// are NEVER bypassed by this flag.
	AllowGoInstallOverride bool

	MaxDownloadBytes int64 // Default 256 MiB
	MaxExtractBytes  int64 // Default 512 MiB

	ExecutablePath string // Defaults to os.Executable()
	BinaryName     string // Defaults to AppName or basename(ExecutablePath)
	Channel        string
	TargetVersion  string
	GOOS           string // Defaults to runtime.GOOS
	GOARCH         string // Defaults to runtime.GOARCH

	LockPath       string
	CacheDir       string
	CacheTTL       time.Duration // Default 24h
	RefreshTimeout time.Duration // Default 2s

	Now        func() time.Time
	Getenv     func(string) string
	IsTerminal func() bool

	// detectFn and executableFn are internal test seams.
	detectFn     func(string) ManagerInfo
	executableFn func() (string, error)
}

// Updater orchestrates checking, planning, verifying, and applying updates.
type Updater struct {
	cfg        Config
	current    Version
	target     Version
	applier    Applier
	verifier   *Verifier
	goos       string
	goarch     string
	binaryName string

	bgMu       sync.Mutex
	bgWG       sync.WaitGroup
	refreshing atomic.Bool
}

// New validates cfg and constructs an Updater.
// It fails closed with ErrNoPublicKeys when both PublicKeys and RootKeys are
// empty unless cfg.InsecureSkipVerifySignature is explicitly set to true.
// With signature verification on, AppName is required: the name a release is
// signed for is never guessed from the running executable.
func New(cfg Config) (*Updater, error) {
	if cfg.Source == nil {
		return nil, fmt.Errorf("molt: Source is required")
	}
	if !cfg.InsecureSkipVerifySignature {
		if len(cfg.PublicKeys) == 0 && len(cfg.RootKeys) == 0 {
			return nil, ErrNoPublicKeys
		}
		if strings.TrimSpace(cfg.AppName) == "" {
			return nil, errors.New("molt: AppName is required when signature verification is on")
		}
	}
	for _, kid := range cfg.RevokedKIDs {
		if kid == "" || strings.TrimSpace(kid) != kid {
			return nil, fmt.Errorf("molt: RevokedKIDs entry %q may not be empty or padded with spaces", kid)
		}
	}

	var cur Version
	cv := strings.TrimSpace(cfg.CurrentVersion)
	if cv != "" && !strings.EqualFold(cv, "dev") {
		parsed, err := ParseVersion(cv)
		if err != nil {
			return nil, fmt.Errorf("current version: %w", err)
		}
		cur = parsed
	}

	var target Version
	if tv := strings.TrimSpace(cfg.TargetVersion); tv != "" {
		parsed, err := ParseVersion(tv)
		if err != nil {
			return nil, fmt.Errorf("target version: %w", err)
		}
		target = parsed
	}

	if cfg.MaxDownloadBytes <= 0 {
		cfg.MaxDownloadBytes = defaultMaxDownloadSize
	}
	if cfg.MaxExtractBytes <= 0 {
		cfg.MaxExtractBytes = defaultMaxExtractSize
	}
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = defaultCacheTTL
	}
	if cfg.RefreshTimeout <= 0 {
		cfg.RefreshTimeout = defaultRefreshTimeout
	}

	goos := strings.TrimSpace(cfg.GOOS)
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := strings.TrimSpace(cfg.GOARCH)
	if goarch == "" {
		goarch = runtime.GOARCH
	}

	binaryName := strings.TrimSpace(cfg.BinaryName)
	if binaryName == "" {
		binaryName = strings.TrimSpace(cfg.AppName)
	}

	applier := cfg.Applier
	if applier == nil {
		applier = &BinaryApplier{BinaryName: binaryName}
	}

	return &Updater{
		cfg:        cfg,
		current:    cur,
		target:     target,
		applier:    applier,
		verifier:   &Verifier{PublicKeys: cfg.PublicKeys, RootKeys: cfg.RootKeys, RevokedKIDs: cfg.RevokedKIDs, Now: cfg.Now},
		goos:       goos,
		goarch:     goarch,
		binaryName: binaryName,
	}, nil
}

// checkPinnedVersion refuses a release other than the one TargetVersion pins.
// It runs in the updater so every Source is held to the pin, not only the ones
// that fetch by tag themselves.
func (u *Updater) checkPinnedVersion(rel *Release) error {
	if u.target.IsZero() {
		return nil
	}
	if u.target.String() != rel.Version.String() {
		return fmt.Errorf("%w: pinned %s, source offered %s", ErrVersionMismatch, u.target, rel.Version)
	}
	return nil
}

func (u *Updater) now() time.Time {
	if u.cfg.Now != nil {
		return u.cfg.Now().UTC()
	}
	return time.Now().UTC()
}

func (u *Updater) resolveTarget() (Target, error) {
	exe := strings.TrimSpace(u.cfg.ExecutablePath)
	if exe == "" {
		exeFn := os.Executable
		if u.cfg.executableFn != nil {
			exeFn = u.cfg.executableFn
		}
		var err error
		exe, err = exeFn()
		if err != nil {
			return Target{}, fmt.Errorf("resolving executable path: %w", err)
		}
	}
	resolved := exe
	if r, err := filepath.EvalSymlinks(exe); err == nil && r != "" {
		resolved = r
	}
	appName := u.cfg.AppName
	if appName == "" {
		appName = filepath.Base(exe)
	}
	return Target{
		ExecutablePath: exe,
		ResolvedPath:   resolved,
		AppName:        appName,
		CurrentVersion: u.current,
	}, nil
}

func (u *Updater) detectManager(exePath string) ManagerInfo {
	if u.cfg.detectFn != nil {
		return u.cfg.detectFn(exePath)
	}
	return DetectManager(exePath)
}

func (u *Updater) checkManagerGuard(mgr ManagerInfo) error {
	if !mgr.IsManaged() {
		return nil
	}
	if mgr.Kind == ManagerGoInstall && u.cfg.AllowGoInstallOverride {
		return nil
	}
	return &ManagedInstallError{Manager: mgr}
}

// Check queries the configured Source for the latest release and returns update availability,
// package-manager status, and anti-downgrade classification without modifying disk state.
func (u *Updater) Check(ctx context.Context) (*CheckResult, error) {
	target, err := u.resolveTarget()
	if err != nil {
		return nil, err
	}
	mgr := u.detectManager(target.ExecutablePath)
	return u.checkWithContext(ctx, "", target, mgr)
}

func (u *Updater) checkWithContext(ctx context.Context, etag string, target Target, mgr ManagerInfo) (*CheckResult, error) {
	rel, err := u.cfg.Source.Latest(ctx, CheckRequest{
		Current:       u.current,
		GOOS:          u.goos,
		GOARCH:        u.goarch,
		Channel:       u.cfg.Channel,
		ETag:          etag,
		TargetVersion: u.cfg.TargetVersion,
	})
	if err != nil {
		return nil, err
	}

	res := &CheckResult{
		Current:           u.current,
		Manager:           mgr,
		SignatureRequired: !u.cfg.InsecureSkipVerifySignature,
		ETag:              rel.ETag,
		NotModified:       rel.NotModified,
		UpgradeRequired:   rel.UpgradeRequired,
	}
	if rel.NotModified {
		return res, nil
	}
	if err := u.checkPinnedVersion(rel); err != nil {
		return nil, err
	}

	res.Latest = rel.Version
	res.ReleaseURL = rel.URL
	res.ReleaseNotes = rel.Notes

	if !u.current.IsZero() {
		cmpVal := rel.Version.Compare(u.current)
		res.UpdateAvailable = cmpVal > 0
		res.Downgrade = cmpVal < 0
	} else {
		res.UpdateAvailable = !rel.Version.IsZero()
	}

	binName := u.binaryName
	if binName == "" {
		binName = target.AppName
	}
	if asset, err := u.matchAsset(rel.Assets, binName, target); err == nil {
		res.Asset = &asset
	}
	return res, nil
}

type rawArtifactApplier interface {
	expectsRawArtifact() bool
}

type assetMatcherApplier interface {
	matchAsset(assets []Asset, goos, goarch, binaryName string, target Target) (Asset, error)
}

func (u *Updater) matchAsset(assets []Asset, binName string, target Target) (Asset, error) {
	if matcher, ok := u.applier.(assetMatcherApplier); ok {
		return matcher.matchAsset(assets, u.goos, u.goarch, binName, target)
	}
	return MatchAsset(assets, u.goos, u.goarch, binName)
}

type heldLockKey struct{}

func withHeldLock(ctx context.Context, lockPath string) context.Context {
	return context.WithValue(ctx, heldLockKey{}, filepath.Clean(lockPath))
}

func hasHeldLock(ctx context.Context, lockPath string) bool {
	held, ok := ctx.Value(heldLockKey{}).(string)
	return ok && held != "" && held == filepath.Clean(lockPath)
}

// Plan computes a dry-run update plan showing exact version delta, matched asset,
// package-manager status, and target writability without modifying disk state.
func (u *Updater) Plan(ctx context.Context) (*Plan, error) {
	target, err := u.resolveTarget()
	if err != nil {
		return nil, err
	}
	mgr := u.detectManager(target.ExecutablePath)

	check, err := u.checkWithContext(ctx, "", target, mgr)
	if err != nil {
		return nil, err
	}

	plan := &Plan{
		Current:           u.current,
		Target:            check.Latest,
		UpdateAvailable:   check.UpdateAvailable,
		Downgrade:         check.Downgrade,
		Asset:             check.Asset,
		ExecutablePath:    target.ExecutablePath,
		ResolvedPath:      target.ResolvedPath,
		Manager:           mgr,
		CanApply:          true,
		SignatureRequired: !u.cfg.InsecureSkipVerifySignature,
		UpgradeRequired:   check.UpgradeRequired,
	}

	if err := u.checkManagerGuard(mgr); err != nil {
		plan.CanApply = false
		plan.BlockedReason = err.Error()
		return plan, nil
	}
	if err := u.applier.CanApply(ctx, target); err != nil {
		plan.CanApply = false
		plan.BlockedReason = err.Error()
		return plan, nil
	}
	if check.Downgrade && !u.cfg.AllowDowngrade {
		plan.CanApply = false
		plan.BlockedReason = fmt.Sprintf("target %s is older than current %s", check.Latest, u.current)
		return plan, nil
	}
	if !check.UpdateAvailable && !u.cfg.AllowDowngrade {
		plan.CanApply = false
		plan.BlockedReason = fmt.Sprintf("already on %s", u.current)
		return plan, nil
	}
	if check.Asset == nil {
		plan.CanApply = false
		plan.BlockedReason = fmt.Sprintf("no matching asset for %s/%s", u.goos, u.goarch)
		return plan, nil
	}
	return plan, nil
}

// Apply executes the strict fail-closed update pipeline:
//  1. Package-manager guard
//  2. Applier.CanApply writability check (fail fast before download)
//  3. Source.Latest + anti-downgrade check
//  4. Bounded HTTPS-only download of artifact, checksums, and signatures
//  5. Fail-closed Ed25519 signature verification -> SHA-256 verification -> safe archive extraction
//  6. Optional cross-process lock + Applier.Apply, always cleaning up staging temp dirs
func (u *Updater) Apply(ctx context.Context) (*ApplyResult, error) {
	// 1. Package-manager guard
	target, err := u.resolveTarget()
	if err != nil {
		return nil, err
	}
	mgr := u.detectManager(target.ExecutablePath)
	if err := u.checkManagerGuard(mgr); err != nil {
		return nil, err
	}

	// 2. Fail fast on writability before any network download
	if err := u.applier.CanApply(ctx, target); err != nil {
		return nil, err
	}

	// 3. Query latest release + anti-downgrade guard
	rel, err := u.cfg.Source.Latest(ctx, CheckRequest{
		Current:       u.current,
		GOOS:          u.goos,
		GOARCH:        u.goarch,
		Channel:       u.cfg.Channel,
		TargetVersion: u.cfg.TargetVersion,
	})
	if err != nil {
		return nil, err
	}
	if rel.NotModified || rel.Version.IsZero() {
		return nil, fmt.Errorf("molt: source returned no release version")
	}
	if err := u.checkPinnedVersion(rel); err != nil {
		return nil, err
	}

	if !u.current.IsZero() {
		cmpVal := rel.Version.Compare(u.current)
		if cmpVal == 0 && !u.cfg.AllowDowngrade {
			return nil, fmt.Errorf("%w: %s", ErrAlreadyCurrent, u.current)
		}
		if cmpVal < 0 && !u.cfg.AllowDowngrade {
			return nil, fmt.Errorf("%w: target %s < current %s", ErrDowngrade, rel.Version, u.current)
		}
	}

	binName := u.binaryName
	if binName == "" {
		binName = target.AppName
	}
	asset, err := u.matchAsset(rel.Assets, binName, target)
	if err != nil {
		return nil, err
	}

	// 4. Create staging dir (always cleaned up on return) and download bounded over HTTPS
	stageDir, err := os.MkdirTemp("", "molt-stage-*")
	if err != nil {
		return nil, fmt.Errorf("creating staging directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(stageDir) }()

	artifactPath := filepath.Join(stageDir, sanitizeBaseName(asset.Name))
	if artifactPath == stageDir {
		artifactPath = filepath.Join(stageDir, "artifact")
	}
	if err := u.downloadToFile(ctx, asset, artifactPath); err != nil {
		return nil, err
	}

	// 5. Verify Ed25519 signature (FAIL-CLOSED) -> verify exact SHA-256 -> extract safely
	verifiedSHA, verifiedKID, sigVerified, err := u.verifyArtifact(ctx, rel, asset, artifactPath)
	if err != nil {
		return nil, err
	}

	var extractDir, stagedBin string
	if raw, ok := u.applier.(rawArtifactApplier); ok && raw.expectsRawArtifact() {
		extractDir = stageDir
		stagedBin = artifactPath
	} else {
		extractDir = filepath.Join(stageDir, "extracted")
		stagedBin, err = Extract(artifactPath, extractDir, asset.Format, binName, u.cfg.MaxExtractBytes)
		if err != nil {
			return nil, err
		}
	}

	// 6. Optional cross-process lock + Applier.Apply
	if lockPath := strings.TrimSpace(u.cfg.LockPath); lockPath != "" {
		unlock, err := Lock(lockPath)
		if err != nil {
			return nil, err
		}
		defer func() { _ = unlock() }()
		ctx = withHeldLock(ctx, lockPath)
	}

	staged := StagedUpdate{
		Release:  rel,
		Asset:    asset,
		FilePath: stagedBin,
		Dir:      extractDir,
		SHA256:   verifiedSHA,
		Target:   target,
	}
	if err := u.applier.Apply(ctx, staged); err != nil {
		return nil, err
	}

	return &ApplyResult{
		PreviousVersion:   u.current,
		NewVersion:        rel.Version,
		Asset:             asset,
		SHA256:            verifiedSHA,
		SignatureVerified: sigVerified,
		SigningKeyID:      verifiedKID,
		ExecutablePath:    resolveTargetPath(target),
	}, nil
}

func (u *Updater) verifyArtifact(ctx context.Context, rel *Release, asset Asset, artifactPath string) (shaHex, kid string, sigVerified bool, err error) {
	if u.cfg.InsecureSkipVerifySignature {
		// Even when signature verification is explicitly opted out, still verify SHA-256 if published.
		if asset.SHA256 != "" {
			got, err := VerifySHA256(artifactPath, asset.SHA256)
			return got, "", false, err
		}
		if rel.ChecksumsAsset != nil {
			csBytes, err := u.downloadBytes(ctx, *rel.ChecksumsAsset, defaultMaxMetadataSize)
			if err != nil {
				return "", "", false, err
			}
			sums, err := ParseChecksums(csBytes)
			if err != nil {
				return "", "", false, err
			}
			expected, ok := lookupChecksum(sums, asset.Name)
			if !ok {
				return "", "", false, fmt.Errorf("%w: %s", ErrChecksumMissing, asset.Name)
			}
			got, err := VerifySHA256(artifactPath, expected)
			return got, "", false, err
		}
		got, err := SHA256File(artifactPath)
		return got, "", false, err
	}

	// Fetch the Tier 2 signing-keys.json + signing-keys.json.sig. When RootKeys
	// are configured the list is mandatory and is the only key authority.
	var signingKeysJSON, signingKeysSig []byte
	if len(u.cfg.RootKeys) > 0 {
		if rel.SigningKeysAsset == nil {
			return "", "", false, fmt.Errorf("%w: RootKeys are set but the release has no signing-keys.json", ErrKeyUnknown)
		}
		signingKeysJSON, err = u.downloadBytes(ctx, *rel.SigningKeysAsset, defaultMaxMetadataSize)
		if err != nil {
			return "", "", false, fmt.Errorf("downloading signing-keys.json: %w", err)
		}
		keysSigURL := rel.SigningKeysAsset.SignatureURL
		if keysSigURL == "" {
			return "", "", false, fmt.Errorf("%w: signing-keys.json.sig", ErrSignatureMissing)
		}
		signingKeysSig, err = u.downloadSignature(ctx, Asset{
			Name: rel.SigningKeysAsset.Name + ".sig",
			URL:  keysSigURL,
			Kind: AssetKindSig,
		})
		if err != nil {
			return "", "", false, err
		}
	}

	// Path A: Checksums file + detached checksums signature (GoReleaser standard).
	if rel.ChecksumsAsset != nil {
		var sigAsset *Asset
		switch {
		case rel.ChecksumsAsset.SignatureURL != "":
			sigAsset = &Asset{
				Name: rel.ChecksumsAsset.Name + ".sig",
				URL:  rel.ChecksumsAsset.SignatureURL,
				Kind: AssetKindSig,
			}
		case rel.SignatureAsset != nil:
			sigAsset = rel.SignatureAsset
		default:
			return "", "", false, fmt.Errorf("%w: no signature for %s", ErrSignatureMissing, rel.ChecksumsAsset.Name)
		}

		checksumsBytes, err := u.downloadBytes(ctx, *rel.ChecksumsAsset, defaultMaxMetadataSize)
		if err != nil {
			return "", "", false, fmt.Errorf("downloading checksums: %w", err)
		}
		sigBytes, err := u.downloadSignature(ctx, *sigAsset)
		if err != nil {
			return "", "", false, err
		}
		kid, err = u.verifier.Verify(u.cfg.AppName, rel.Version, checksumsBytes, sigBytes, signingKeysJSON, signingKeysSig)
		if err != nil {
			return "", "", false, err
		}
		sums, err := ParseChecksums(checksumsBytes)
		if err != nil {
			return "", "", false, err
		}
		expected, ok := lookupChecksum(sums, asset.Name)
		if !ok {
			return "", "", false, fmt.Errorf("%w: %s", ErrChecksumMissing, asset.Name)
		}
		got, err := VerifySHA256(artifactPath, expected)
		if err != nil {
			return "", "", false, err
		}
		return got, kid, true, nil
	}

	// Path B: Signed manifest.json + per-asset SHA-256 (ManifestSource).
	if len(rel.ManifestBytes) > 0 && rel.SignatureAsset != nil {
		sigBytes, err := u.downloadSignature(ctx, *rel.SignatureAsset)
		if err != nil {
			return "", "", false, err
		}
		kid, err = u.verifier.Verify(u.cfg.AppName, rel.Version, rel.ManifestBytes, sigBytes, signingKeysJSON, signingKeysSig)
		if err != nil {
			return "", "", false, err
		}
		if strings.TrimSpace(asset.SHA256) == "" {
			return "", "", false, fmt.Errorf("%w: manifest asset %s missing sha256", ErrChecksumMissing, asset.Name)
		}
		got, err := VerifySHA256(artifactPath, asset.SHA256)
		if err != nil {
			return "", "", false, err
		}
		return got, kid, true, nil
	}

	// A release must sign either a checksums file or a manifest. A directly
	// signed artifact is not a supported form.
	return "", "", false, fmt.Errorf("%w: release %s signs neither a checksums file nor a manifest", ErrSignatureMissing, rel.Version)
}

func lookupChecksum(sums map[string]string, assetName string) (string, bool) {
	if s, ok := sums[assetName]; ok {
		return s, true
	}
	base := filepath.Base(assetName)
	if s, ok := sums[base]; ok {
		return s, true
	}
	return "", false
}

func (u *Updater) downloadToFile(ctx context.Context, asset Asset, dstPath string) error {
	if _, err := validateURL(asset.URL, u.cfg.AllowInsecureHTTP); err != nil {
		return err
	}
	rc, err := u.cfg.Source.Open(ctx, asset)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()

	f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, copyErr := copyBounded(f, rc, u.cfg.MaxDownloadBytes)
	closeErr := f.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

func (u *Updater) downloadBytes(ctx context.Context, asset Asset, maxBytes int64) ([]byte, error) {
	if _, err := validateURL(asset.URL, u.cfg.AllowInsecureHTTP); err != nil {
		return nil, err
	}
	rc, err := u.cfg.Source.Open(ctx, asset)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return readBounded(rc, maxBytes)
}

func (u *Updater) downloadSignature(ctx context.Context, asset Asset) ([]byte, error) {
	data, err := u.downloadBytes(ctx, asset, defaultMaxMetadataSize)
	if err != nil {
		var statusErr *httpStatusError
		if errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusNotFound {
			return nil, fmt.Errorf("%w: %s (404)", ErrSignatureMissing, asset.Name)
		}
		return nil, err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, ErrSignatureMissing
	}
	return data, nil
}

// CheckCached returns cached update availability immediately without blocking on
// the network. If the cache is missing or older than CacheTTL (default 24h), it
// triggers a bounded background refresh (default 2s). It performs zero network
// requests when suppressed by environment variables, CI, non-TTY stderr, or dev version.
func (u *Updater) CheckCached(ctx context.Context) (*CheckResult, error) {
	isTTY := false
	if u.cfg.IsTerminal != nil {
		isTTY = u.cfg.IsTerminal()
	} else {
		isTTY = IsTerminal(os.Stderr)
	}
	getenv := u.cfg.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}

	res := &CheckResult{
		Current:           u.current,
		SignatureRequired: !u.cfg.InsecureSkipVerifySignature,
		FromCache:         true,
	}

	// Evaluate suppression before resolving target or running manager probes.
	if ShouldSkipCheck(u.cfg.AppName, u.cfg.CurrentVersion, isTTY, getenv) {
		return res, nil
	}

	target, _ := u.resolveTarget()
	mgr := u.detectManager(target.ExecutablePath)
	res.Manager = mgr

	cachePath, err := resolveCacheFilePath(u.cfg.AppName, u.cfg.CacheDir)
	if err != nil {
		return res, nil
	}

	entry, _ := readCacheFile(cachePath)
	now := u.now()
	var prevETag string
	stale := true

	if entry != nil {
		prevETag = entry.ETag
		if !entry.CheckedAt.IsZero() && now.Sub(entry.CheckedAt) < u.cfg.CacheTTL {
			stale = false
		}
		if entry.LatestVersion != "" {
			if latest, err := ParseVersion(entry.LatestVersion); err == nil {
				res.Latest = latest
				res.ReleaseURL = entry.ReleaseURL
				res.ETag = entry.ETag
				if !u.current.IsZero() {
					res.UpdateAvailable = u.current.Less(latest)
				}
			}
		}
		if !u.target.IsZero() && !res.Latest.IsZero() && res.Latest.String() != u.target.String() {
			// The cache can hold a release the pin forbids; never advertise it.
			// The next successful refresh writes the pinned version.
			res.Latest = Version{}
			res.ReleaseURL = ""
			res.UpdateAvailable = false
		}
	}

	if stale && u.refreshing.CompareAndSwap(false, true) {
		// Hold bgMu around Add so it can never run concurrently with Wait at a
		// zero counter (sync.WaitGroup misuse panic under concurrent callers).
		u.bgMu.Lock()
		u.bgWG.Add(1)
		u.bgMu.Unlock()
		bgCtx := context.WithoutCancel(ctx)
		go func() {
			defer u.bgWG.Done()
			defer u.refreshing.Store(false)

			refreshCtx, cancel := context.WithTimeout(bgCtx, u.cfg.RefreshTimeout)
			defer cancel()

			fresh, err := u.checkWithContext(refreshCtx, prevETag, target, mgr)
			if err != nil {
				return
			}
			updated := CacheEntry{
				CheckedAt: u.now(),
				ETag:      fresh.ETag,
			}
			if fresh.NotModified && entry != nil {
				if updated.ETag == "" {
					updated.ETag = entry.ETag
				}
				updated.LatestVersion = entry.LatestVersion
				updated.ReleaseURL = entry.ReleaseURL
			} else if !fresh.Latest.IsZero() {
				updated.LatestVersion = fresh.Latest.String()
				updated.ReleaseURL = fresh.ReleaseURL
			}
			_ = writeCacheFileAtomic(cachePath, updated)
		}()
	}

	return res, nil
}

// Wait blocks until any in-flight background cache refresh launched by CheckCached completes.
func (u *Updater) Wait() {
	u.bgMu.Lock()
	defer u.bgMu.Unlock()
	u.bgWG.Wait()
}
