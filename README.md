# molt

Zero-dependency Go self-updater (`go 1.24+`) with fail-closed Ed25519 signature verification, offline-root key rotation, package-manager guards, safe archive extraction, and atomic cross-platform binary replacement.

- **Zero external dependencies** in root `github.com/spf13/molt` (Go standard library only).
- **Fail-closed verification**: domain-separated Ed25519 (`"molt-v1\x00" || payload`) + constant-time SHA-256; never falls back to checksum-only.
- **Two-tier trust model**: Tier 1 embedded public keys (multi-key overlap rotation) and Tier 2 offline root keys delegating to time-bounded, revocable CI keys via `signing-keys.json`.
- **Package-manager guards**: detects Homebrew, Nix, Snap, Flatpak, APT, RPM, Scoop, Winget, Mac App Store, Microsoft Store, macOS App Translocation, and `go install`.
- **Safe archives & atomic replacement**: kernel-confined `os.Root` extraction with zip-slip/symlink/size-cap guards, sibling atomic rename on Unix, two-step backup/rollback rename + `CleanupOld` on Windows, and cross-process file locking (`flock` / `LockFileEx`).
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

## Local Multi-Module Development

Before `v0.1.0` is tagged, test both the root module and `cobracmd` together using a local (gitignored) Go workspace:

```sh
go work init . ./cobracmd
go work edit -replace github.com/spf13/molt@v0.0.0=.
go test -race ./... ./cobracmd/...
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
