# molt

Zero-dependency Go self-updater (`go 1.24+`) with fail-closed Ed25519 signature verification, offline-root key rotation, package-manager guards, safe archive extraction, and atomic cross-platform binary replacement.

- **Zero external dependencies** in root `github.com/spf13/molt` (Go standard library only).
- **Fail-closed verification**: domain-separated Ed25519 (`"molt-v1\x00" || payload`) + constant-time SHA-256; never falls back to checksum-only.
- **Two-tier trust model**: Tier 1 embedded public keys (multi-key overlap rotation) and Tier 2 offline root keys delegating to time-bounded, revocable CI keys via `signing-keys.json`.
- **Package-manager guards**: detects Homebrew, Nix, Snap, Flatpak, APT, RPM, Scoop, Winget, Mac App Store, Microsoft Store, macOS App Translocation, and `go install`.
- **Safe archives & atomic replacement**: kernel-confined `os.Root` extraction with zip-slip/symlink/NTFS-ADS/size-cap guards, sibling atomic rename on Unix, two-step backup/rollback rename + `CleanupOld` on Windows, macOS `.app` bundle replacement (`AppBundleApplier`), Windows WiX MSI handoff (`MSIApplier`), and cross-process file locking (`flock` / `LockFileEx`).
- **Optional Cobra integration**: nested submodule `github.com/spf13/molt/cobracmd` keeps Cobra out of the root dependency graph.

## Install

```sh
go get github.com/spf13/molt
```

Optional Cobra subcommand:

```sh
go get github.com/spf13/molt/cobracmd
```

## Quick Start

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/spf13/molt"
)

const releasePubKey = "<base64-or-pem-public-key>"

func main() {
	pub, err := molt.ParsePublicKey("release-2026", releasePubKey)
	if err != nil {
		log.Fatal(err)
	}
	src, err := molt.NewGitHubSource(molt.GitHubConfig{
		Owner: "acme",
		Repo:  "mycli",
	})
	if err != nil {
		log.Fatal(err)
	}
	updater, err := molt.New(molt.Config{
		AppName:        "mycli",
		CurrentVersion: "v0.1.0",
		Source:         src,
		PublicKeys:     []molt.PublicKey{pub},
	})
	if err != nil {
		log.Fatal(err)
	}

	res, err := updater.Apply(context.Background())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Updated %s -> %s\n", res.PreviousVersion, res.NewVersion)
}
```

On startup (especially on Windows), sweep stale `.old.<pid>` files left by prior updates:

```go
if exe, err := os.Executable(); err == nil {
	_ = molt.CleanupOld(exe)
}
```

## Drop-In Cobra Command (`cobracmd`)

```go
rootCmd.AddCommand(cobracmd.New(cobracmd.Config{
	Molt: molt.Config{
		AppName:        "mycli",
		CurrentVersion: version,
		Source:         src,
		PublicKeys:     []molt.PublicKey{pub},
	},
}))

// Print 1 muted line to stderr when a cached update is available.
// Automatically suppressed on non-TTY stderr, CI, NO_UPDATE_CHECK=1,
// MYCLI_NO_UPDATE_CHECK=1, --json, --quiet, and dev builds.
cobracmd.Notice(os.Stderr, cobracmdCfg)
```

Supported flags:
- `-n`, `--preview` — dry-run showing version delta, asset, manager, and verification status (zero disk writes)
- `--check` — check availability only
- `--json` — machine-readable JSON on stdout
- `-y`, `--yes` — skip interactive confirmation prompt
- `--version <v>` — pin a target version
- `--force` — override `go install` warning (never bypasses package-DB managers or signature checks)

## Signing Releases with `cmd/moltsign` & GoReleaser

Generate an Ed25519 key pair:

```sh
go run github.com/spf13/molt/cmd/moltsign keygen \
  --kid release-2026 \
  --out-priv release.key \
  --out-pub release.pub
```

Sign and verify locally:

```sh
go run github.com/spf13/molt/cmd/moltsign sign --key release.key --kid release-2026 checksums.txt
go run github.com/spf13/molt/cmd/moltsign verify --pub release.pub --sig checksums.txt.sig checksums.txt
```

### GoReleaser `.goreleaser.yaml` snippet

Store the PEM private key in CI secret `MOLT_SIGNING_KEY` and add:

```yaml
signs:
  - artifacts: checksum
    cmd: go
    args: ["run", "github.com/spf13/molt/cmd/moltsign", "sign", "--key", "env:MOLT_SIGNING_KEY", "--kid", "release-2026", "${artifact}"]
    signature: "${artifact}.sig"
```

### Offline-Root Key Rotation (Tier 2)

Pin offline `RootKeys` in `molt.Config` and publish a root-signed `signing-keys.json` + `signing-keys.json.sig`:

```json
{
  "v": 1,
  "keys": [
    {
      "kid": "ci-2026-q2",
      "pub": "<base64-ed25519-public-key>",
      "not_before": "2026-04-01T00:00:00Z",
      "not_after": "2026-07-01T00:00:00Z"
    }
  ],
  "revoked_kids": ["ci-2026-q1"]
}
```

Sign the rotation manifest offline with the root key:

```sh
go run github.com/spf13/molt/cmd/moltsign sign-keys \
  --root-key root.key \
  --root-kid root-1 \
  signing-keys.json
```

## Generic Manifest & Authenticated Sources

Use `ManifestSource` for R2/S3/CDN hosting with ETag caching and custom headers (e.g., Bearer tokens via `HeaderFunc`):

```go
src, err := molt.NewManifestSource(molt.ManifestConfig{
	URL: "https://releases.example.com/mycli/manifest.json",
	HeaderFunc: func(ctx context.Context) (http.Header, error) {
		h := make(http.Header)
		h.Set("Authorization", "Bearer "+token)
		return h, nil
	},
})
```

## Cache & Opt-Out Environment Variables

`Updater.CheckCached` persists `update-check.json` (`0600`) under `os.UserCacheDir()/<app>/` with a 24-hour TTL and 2-second bounded background refresh. Zero network requests are made when any of the following hold:

- `NO_UPDATE_CHECK=1`
- `<APP>_NO_UPDATE_CHECK=1`
- `CI=true` or `CI=1`
- `GITHUB_ACTIONS=true`
- `stderr` is not a TTY
- `CurrentVersion` is empty or `"dev"`

## macOS `.app` Bundles & Windows WiX MSI (Dual GUI + Companion CLI Sync)

When a desktop application ships both a GUI and a bundled companion CLI (such as a symlinked `/usr/local/bin/mycli -> /Applications/MyApp.app/Contents/MacOS/mycli` on macOS or a per-user WiX MSI install on Windows), use `AppBundleApplier` and `MSIApplier` with a shared `LockPath` and `BusyCheck` hook so GUI and CLI always stay in sync and never interrupt active work.

### macOS `AppBundleApplier`

- Rejects `/AppTranslocation/` in `CanApply` before download (`ErrAppTranslocated`).
- Checks parent directory writability before staging; supports `OnNotWritable` fallback (defaulting to opening a verified `.dmg` in Finder via `open`).
- Extracts signed `.app` `.zip` archives with `ditto -x -k` (preserving xattrs, symlinks, and executable bits), verifies `codesign --verify --deep --strict`, designated Apple `TeamID` requirement, and Gatekeeper (`spctl --assess --type execute`) fail-closed before touching the live bundle.
- Runs `BusyCheck`, optionally stops the running GUI (`StopRunning`), atomically swaps `.app` with rollback on failure, and relaunches via `open -n`.

```go
applier := &molt.AppBundleApplier{
	AppPath:  "/Applications/MyApp.app",
	TeamID:   "ABCDE12345",
	LockPath: filepath.Join(cacheDir, "update.lock"),
	BusyCheck: func(ctx context.Context) error {
		if guiHasActiveJob() {
			return fmt.Errorf("%w: active job running", molt.ErrBusy)
		}
		return nil
	},
	StopRunning: stopRunningGUI,
}
```

### Windows `MSIApplier`

- Verifies Authenticode fail-closed (`Get-AuthenticodeSignature` with `-NoProfile -NonInteractive`, asserting `Status == Valid` plus pinned `ExpectedThumbprint` and/or `ExpectedPublisher`) before launching `msiexec.exe`.
- Copies the verified `.msi` to a private temp directory outside the install dir and launches a detached PowerShell helper (`CREATE_BREAKAWAY_FROM_JOB | DETACHED_PROCESS`) that waits for `WaitPIDs` (including the invoking CLI via `IncludeCurrentPID: true`), runs `msiexec.exe /i "<msiPath>" /qn /norestart`, relaunches `RelaunchExe`, and removes its temp directory — avoiding Windows `ERROR_SUCCESS_REBOOT_REQUIRED` (`3010`) file-lock errors.

```go
applier := &molt.MSIApplier{
	ExpectedThumbprint: "0123456789ABCDEF0123456789ABCDEF01234567",
	ExpectedPublisher:  "Acme Corp",
	LockPath:           filepath.Join(cacheDir, "update.lock"),
	BusyCheck:          checkGUINotBusy,
	WaitPIDs:           runningGUIPIDs,
	IncludeCurrentPID:  true,
	RelaunchExe:        `C:\Users\Alice\AppData\Local\Programs\MyApp\MyApp.exe`,
}
```

## Local Multi-Module Development

Test the root module and the `cobracmd` submodule together against local edits using a gitignored Go workspace:

```sh
go work init . ./cobracmd
go work edit -replace github.com/spf13/molt@v0.1.0=.
go test -race ./... ./cobracmd/...
rm -f go.work go.work.sum
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
