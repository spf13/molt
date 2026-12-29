# molt

[Website](https://molt.spf13.com) · [Docs](https://molt.spf13.com/docs/) · [Security](https://molt.spf13.com/docs/security/) · [Go reference](https://pkg.go.dev/github.com/spf13/molt)

Zero-dependency Go self-updater (`go 1.24+`) with fail-closed Ed25519 signature verification, offline-root key rotation, package-manager guards, safe archive extraction, and cross-platform binary replacement (one rename on Linux and macOS, two on Windows).

- **Zero external dependencies** in root `github.com/spf13/molt` (Go standard library only).
- **Fail-closed verification**: Ed25519 over a framed message (domain string, app name, release version, payload) + constant-time SHA-256; never falls back to checksum-only.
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
	"errors"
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
	if errors.Is(err, molt.ErrAlreadyCurrent) {
		fmt.Println("Already up to date")
		return
	}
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
- `-n`, `--preview` — dry-run showing version delta, asset, and manager; it installs nothing (it creates and deletes a probe file to test writability). Its Verify line only says whether a signature will be required; nothing is verified until apply.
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

On Linux and macOS a private key file that does not exist yet is created
`0600`; an existing file keeps its permissions. On Windows the file gets its
folder's permissions instead: keep it in a directory only you can read.

Sign and verify locally:

```sh
go run github.com/spf13/molt/cmd/moltsign sign --key release.key --kid release-2026 --app mycli --version 1.4.0 checksums.txt
go run github.com/spf13/molt/cmd/moltsign verify --pub release.pub --sig checksums.txt.sig --app mycli --version 1.4.0 checksums.txt
```

`--app` must equal the application's `Config.AppName` exactly; otherwise every
update is refused.

A signed checksums file may list only this app's files from this release. A
cumulative file brings back the old-version hole, where a file from an earlier
release can be served as this one; a file covering several apps lets another
app's file be served in this app's place. A repository that builds several apps
needs one checksums file per app.

### GoReleaser `.goreleaser.yaml` snippet

Store the PEM private key in CI secret `MOLT_SIGNING_KEY` and add:

```yaml
signs:
  - artifacts: checksum
    cmd: go
    args: ["run", "github.com/spf13/molt/cmd/moltsign", "sign", "--key", "env:MOLT_SIGNING_KEY", "--kid", "release-2026", "--app", "{{ .ProjectName }}", "--version", "{{ .Version }}", "${artifact}"]
    signature: "${artifact}.sig"
```

### Offline-Root Key Rotation (Tier 2)

Pin offline `RootKeys` in `molt.Config` and publish a root-signed `signing-keys.json` + `signing-keys.json.sig`:

```json
{
  "v": 2,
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
  --app mycli \
  signing-keys.json
```

## Security Notes (v0.3.0 format)

A release is signed for one app name and one release version, so a signature
made for another app, another version, a key list, or a directly signed file
does not verify. `cfg.AppName` is required whenever signatures are on.

- **Revoked keys.** A holder of a revoked key who also controls the host can
  install anything until the latest `not_after` in any key list ever signed for
  that key. Rotate to a new key; do not extend an old one. Expiry is checked at
  install time, so re-sign the newest release when you rotate.
- **Keep `not_after` short**, about 180 days.
- **Old-style releases are refused**, rollbacks included, unless they are
  re-signed with the v0.3.0 format. Installed older clients stay exposed until
  the user reinstalls by hand.
- **Directly signed files are no longer supported.** Sign a checksums file or a
  manifest.
- **Moving from v0.2.0.** Installed v0.2.0 clients refuse the new signatures, so
  they cannot update themselves: users must reinstall by hand, unless the
  publisher makes a bridge release. A bridge (built with v0.3.0, signed with the
  v0.2.0 moltsign) is possible but fragile: v0.2.0 clients see it only while it
  is the latest, v0.3.0 moltsign cannot sign it, and if it needs a hotfix no
  single signature works for old and new clients. A v0.2.0 client with root
  keys also needs the bridge to carry a key list signed by the v0.2.0 moltsign,
  while later releases need a v2 list; on a manifest host the two lists need
  different URLs.
- **Root keys are the only authority** when `cfg.RootKeys` is set: the release
  must carry a root-signed `signing-keys.json`, and `PublicKeys` are ignored.
- **Manifests that name a checksums file** sign the file names and hashes but
  not the OS and architecture labels. Use a signed manifest when that matters.

Limits to know about:

- A signed release between the installed and the latest version, or one pulled
  since it was published, can still be offered.
- The host can hide updates.
- The downgrade check is off only when the current version is empty or `dev`.
  A pinned target version is still checked, and a target of `dev` makes `New`
  return an error.
- Prereleases can be offered to stable users.
- `Check`, `Plan` and the update notice show data the host supplied; it is not
  verified until apply.
- A revocation needs a release built with the revoked key ID in
  `RevokedKIDs`; re-signing the key list alone does not stop a mirror replay.
- Installs older than that release stay exposed until the key's latest
  `not_after`.
- Never reuse a key ID for a different key.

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

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
