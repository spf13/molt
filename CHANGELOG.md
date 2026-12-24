# Changelog

## v0.3.0

Security release. A release signature now covers the app name and the release
version, so one release cannot be passed off as another app's or another
version's, and a release signature cannot pass as a key-list signature, or the
reverse.

Every version before v0.3.0 is affected. Someone who controls the release host
could install an old signed release as if it were a new one, or get past key
revocation by leaving the key list out of the release. v0.1.0 and v0.2.0 are
retracted in `go.mod`.

### Changed

- Release signatures use format v2. The signed message is the domain string,
  the app name (4-byte big-endian length, then the bytes), the release version
  the same way, and the payload last. v1 signatures are refused with an error
  that says the format is retired.
- `Sign` takes the app name and version: `Sign(priv, kid, app, version, payload)`.
- `Verifier.Verify` takes the app name and version, and `VerifySigningKeys`
  takes the app name.
- `SigningKeysDoc` is version 2 and its signature carries the app name, so a
  list signed for one app does not verify for another. `SignSigningKeys` is new
  and is the only way to sign a list; it checks the list before signing.
- `cfg.AppName` is required when signature verification is on. `New` returns an
  error without it.
- With `RootKeys` set, a root-signed `signing-keys.json` is required and is the
  only authority. `PublicKeys` are ignored, and a key missing from the list is
  refused.
- A pinned `TargetVersion` is enforced by the updater for every source.
- `moltsign sign` and `moltsign verify` require `--app` and `--version`;
  `moltsign sign-keys` requires `--app`.

### Removed

- Directly signed release files. A release must sign a checksums file or a
  manifest; a release with neither returns `ErrSignatureMissing`.
- v1 signatures and `signing-keys.json` v1, `DomainSeparator`, and the
  `moltsign` local copy of the key-list checks.

### Upgrade notes

- Old-style releases are refused, rollbacks included, unless re-signed.
  Installed older clients stay exposed until the user reinstalls by hand.
- Installed v0.2.0 clients refuse the new signatures, so they cannot update
  themselves: users must reinstall by hand, unless the publisher makes a bridge
  release. A bridge built with v0.3.0 and signed with the v0.2.0 moltsign works
  only while it is the latest release, and no single signature can serve both
  old and new clients in a hotfix.
- Keep `not_after` short, about 180 days, and re-sign the newest release when
  rotating keys.
- A signed checksums file may list only this app's files from this release. A
  cumulative file lets an earlier release's file be served as this one, and a
  file covering several apps lets another app's file be served here. A
  repository that builds several apps needs one checksums file per app.
