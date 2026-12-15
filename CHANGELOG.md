# Changelog

## 0.1.0 (2026-12-15)

First release.

- `lockattest pin`: verify each locked file's PEP 740 attestations with
  Sigstore and write the publisher identities to
  `[[packages.attestation-identities]]` in pylock.toml. Earlier pins (in the
  file, or in the committed file at git HEAD) are kept across re-exports and
  version bumps; a changed publisher is refused unless `--accept`ed.
- `lockattest verify`: require every locked file to be attested, for its
  sha256, by a pinned identity. Statuses: ok, unpinned, unattested,
  known-unattested, lost, mismatch, invalid, no-hash, error, skipped.
- `lockattest diff`: offline comparison of pins between two lockfiles or git
  refs, for pull requests.
- Output as text, JSON, Markdown or GitHub annotations with a job summary.
- Composite GitHub Action (`verify`, `pin-check`, `diff`).
