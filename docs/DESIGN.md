# lockattest design

Status: implemented in 0.1.0. Last reviewed 2026-12-15.

## The gap

PEP 740 lets PyPI host *attestations*: Sigstore signatures, made by a Trusted
Publisher such as a GitHub Actions workflow, over each uploaded file's sha256.
Since November 2026, PyPI's project pages show a Security tab and warn when a
release lost provenance or came from a different repository or workflow than
the one before it.

That warning is for people looking at a web page. Nothing acts on it where
dependencies are actually installed:

- PEP 751 gave `pylock.toml` a place for it,
  `[[packages.attestation-identities]]`, and says tools SHOULD fill it in. As
  of late 2026 neither `uv export --format pylock.toml` nor `pip lock` writes
  it.
- No installer reads it. pip's verification plugin is an open proposal
  (pypa/pip#12766). PyPI maintainers have said there is no foreseeable future
  in which pip or uv require attestations.
- The closest tool, `pypi-verify-now`, keeps its own trust-on-first-use file
  of source repositories. It does not use the standard field, and its README
  says it is a stopgap that will never reach 1.0.

So a lockfile pins *what* is installed (hashes) but not *who* published it.
lockattest pins who published it, in the standard field, and checks it.

## What it does

```
uv export --format pylock.toml -o pylock.toml   # or pip lock
lockattest pin                                    # record verified publishers
lockattest verify                                 # CI: every file still attested by them
lockattest diff git:origin/main pylock.toml       # PR review: publisher changes
```

### pin

For each package from an index, for each locked file:

1. Read the project's PEP 691 JSON simple page from the package's `index`
   (one request per project, cached). A PEP 740 index adds a `provenance` URL
   to each file that has attestations. Using the simple page, not a hard-coded
   PyPI URL, makes mirrors and TestPyPI work.
2. Check that the index lists the file with the same sha256 as the lockfile.
3. Fetch the provenance and verify every attestation with Sigstore against
   the publisher the index *claims* for it and the lockfile's sha256. A claim
   is only recorded if the certificate backs it.
4. The package's identities are the deduplicated set of verified publishers
   over all its files.

Files that have no provenance while others in the same release do (common for
old releases, and for files uploaded later) are listed in
`[packages.tool.lockattest] unattested = [...]`, which pylock.toml allows for
tool-specific data. `verify` accepts exactly those files, and `diff` reports it
if the list grows.

### Continuity, not trust on every export

`uv export` regenerates the whole file and drops any identities in it. If
`pin` simply re-read the index after each export, it would trust whatever the
index says *now*, every time, and a changed publisher would be recorded without
a word.

So `pin` looks for an earlier opinion first: identities already in the file,
then the same file at git `HEAD` (`--baseline auto`, the default; or a path or
`git:REF`). Identities follow the package *name* across versions, like SSH
`known_hosts`: a version bump from the same workflow is silent; a different
repository or workflow is reported as `changed` and not written unless the user
passes `--accept NAME`. A package that had a pin and now has no provenance at
all is `dropped`.

### verify

For every locked file: fetch its provenance and require an attestation that
verifies under one of the package's pinned identities for the lockfile's
sha256. No distribution is downloaded; the hash in the lockfile is the subject
being checked.

| status | meaning | fails |
| --- | --- | --- |
| ok | attested by a pinned identity | |
| unpinned | attested, but no identity pinned for the package | `--strict` |
| unattested | no provenance and none pinned | `--strict` |
| known-unattested | listed as unattested when pinned | |
| lost | an identity is pinned but this file has no provenance | yes |
| mismatch | attested, but by an identity that is not pinned | yes |
| invalid | provenance present but no attestation verifies | yes |
| no-hash | a pinned package's file has no sha256 in the lockfile | yes |
| error | index unreachable, file not listed, or hash disagreement | yes |
| skipped | vcs/directory/archive source, or `--ignore` | |

### diff

Offline comparison of two lockfiles (paths or `git:REF`): `changed` and
`dropped` fail; `pinned` (newly pinned), `unchanged`, `new-unpinned` and
`more-unattested` are reported. Meant for pull requests that update the lock.

## Identity comparison

An identity is `kind` plus the publisher keys from the index-hosted attestation
spec, for example `{kind = "GitHub", repository = "pypa/sampleproject",
workflow = "release.yml", environment = "pypi"}`. Only the fields the Sigstore
certificate proves decide whether two identities are the same:

| kind | proven fields |
| --- | --- |
| GitHub | repository, workflow |
| GitLab | repository, workflow_filepath |
| Google | email |
| CircleCI | project_id, pipeline_definition_id, vcs_origin, vcs_ref |

A GitHub `environment` is PyPI's own configuration and is not in the
certificate, so it is recorded for people to read but a change in it alone is
not reported as a different publisher. Unknown kinds are compared on all keys
and cannot be verified (they show up as mismatch), so a future publisher kind
fails closed.

Verification uses `pypi-attestations`, PyPI's own library, so the policy for
each kind (for example, matching the GitHub Build Config URI against the
workflow at the certificate's ref or digest) is the one PyPI uses at upload.

## Threat model

Catches, once a package is pinned:

- A release uploaded with a stolen API token or from a maintainer's laptop:
  no attestation, so `lost` (verify) or `dropped` (pin/diff).
- A release published from a different repository or workflow, for example a
  fork, a renamed or transferred repository, or a newly added workflow: `changed`
  or `mismatch`.
- An extra file added to an existing release without provenance: `lost`.
- An attestation for a different file, or a forged one: `invalid`.
- A mirror or proxy serving a file whose hash differs from the lockfile: `error`.

Does not catch:

- A compromise of the pinned workflow itself (malicious code merged into the
  publishing repository, or a poisoned action it runs). The attestation is
  then genuine. This is what reproducible rebuilds (for example wheelproof,
  oss-rebuild) and code review address.
- Anything in a package's first pin: that step is trust on first use, as with
  `known_hosts`. Review `pin` output when adding a dependency.
- Packages that never publish attestations (about half of a typical
  dependency tree in December 2026). `--strict` makes these visible.

## Trust root

Online (default), sigstore-python refreshes Sigstore's trust root over TUF.
`--offline` (or `LOCKATTEST_OFFLINE=1`) uses the trust root bundled with the
installed sigstore-python, for networks that block `tuf-repo-cdn.sigstore.dev`.
A bundled root can lag a key rotation, so attestations signed after a rotation
may fail offline; upgrading sigstore fixes that.

## Measured

A lock of 25 common packages (fastapi, django, flask, requests, httpx, numpy,
pandas, boto3, pydantic, sqlalchemy, pytest, black, ruff, rich, click, jinja2,
cryptography, pyyaml, attrs, celery, redis, scipy, matplotlib, pillow, and
uvicorn) resolves to 79 packages. On 2026-12-15, 37 of them (47%) had verified
attestations on every locked file; `pin` took 39 s with 8 parallel requests.
numpy, scipy and matplotlib publish from separate `*-release` repositories,
which is the kind of fact a pin makes visible and keeps stable.

## Not in 0.1

- Reading `uv.lock` directly (export to pylock.toml first).
- Indexes that host attestations without a PEP 691 JSON simple page.
- An install-time hook. The intended flow is `verify` in CI before install, or
  `lockattest verify && pip install -r pylock.toml`.
