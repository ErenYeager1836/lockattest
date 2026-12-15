# lockattest

[![CI](https://github.com/ErenYeager1836/lockattest/actions/workflows/ci.yml/badge.svg)](https://github.com/ErenYeager1836/lockattest/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/lockattest)](https://pypi.org/project/lockattest/)
[![Downloads](https://img.shields.io/pypi/dm/lockattest)](https://pypistats.org/packages/lockattest)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](pyproject.toml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

Your lockfile pins **what** you install. lockattest pins **who published it**.

![Demo: a real run, recorded from docs/demo/demo.sh](docs/demo.gif)

PyPI now attaches Sigstore attestations to most new releases of popular
packages (PEP 740), naming the repository and workflow that published each
file. The standard lockfile, `pylock.toml` (PEP 751), has a field for exactly
that: `[[packages.attestation-identities]]`. But no locker fills it in and no
installer checks it, so a release uploaded with a stolen token, or published
from a different repository, installs as quietly as any other.

lockattest fills in that field from verified attestations and fails CI when a
locked file is no longer attested by the publisher you pinned.

```console
$ uv export --format pylock.toml -o pylock.toml
$ lockattest pin
  ok pinned           numpy 2.5.5: GitHub numpy/numpy-release (wheels.yml) [env pypi]
  ok pinned           requests 2.34.2: GitHub psf/requests (publish.yml) [env publish]
  ok pinned           urllib3 2.8.1: GitHub urllib3/urllib3 (publish.yml) [env publish]
warn new-unpinned     pygments 2.21.0: no provenance on index
...
lockattest pin passed: 42 new-unpinned, 37 pinned
```

```toml
[[packages]]
name = "urllib3"
version = "2.8.1"
index = "https://pypi.org/simple"
sdist = { url = "...", hashes = { sha256 = "..." } }
wheels = [{ url = "...", hashes = { sha256 = "..." } }]
attestation-identities = [{kind = "GitHub", environment = "publish", repository = "urllib3/urllib3", workflow = "publish.yml"}]
```

Later, if a locked file of a pinned package has no attestation, or is attested
by a different workflow, `verify` fails. These two runs are from the test
suite, against recorded PyPI responses for `sampleproject` with one file's
provenance removed, then with the pin pointed at another workflow:

```console
$ lockattest verify
FAIL lost             sampleproject 4.0.0 sampleproject-4.0.0.tar.gz: no provenance, but GitHub pypa/sampleproject (release.yml) is pinned
lockattest verify FAILED: 1 lost, 1 ok, 1 skipped, 2 unattested

$ lockattest verify
FAIL mismatch         sampleproject 4.0.0 sampleproject-4.0.0-py3-none-any.whl: attested by GitHub pypa/sampleproject (release.yml); pinned GitHub pypa/sampleproject (publish.yml)
lockattest verify FAILED: 2 mismatch, 1 skipped, 2 unattested
```

## Install

```sh
pipx install lockattest      # or: uv tool install lockattest
```

Python 3.11+. It depends on `pypi-attestations` (PyPI's own verification
library) and `tomlkit`.

## Commands

| command | does | network |
| --- | --- | --- |
| `lockattest pin [pylock.toml]` | verifies every file's attestations and writes the publisher identities into the lockfile | yes |
| `lockattest verify [pylock.toml]` | requires every locked file to be attested, for its exact sha256, by a pinned identity | yes |
| `lockattest diff BASE [HEAD]` | compares pins between two lockfiles, e.g. `git:origin/main` | no |

`verify` downloads no distributions: the sha256 in the lockfile is what the
attestation must cover.

### Pins survive re-exports

`uv export` rewrites the whole lockfile and drops the identities. `pin`
therefore reads the committed file at git `HEAD` as its baseline and keeps
earlier pins across version bumps. If a package's publisher changed, `pin`
reports it and leaves it unpinned until you look:

```console
$ lockattest pin
FAIL changed          sampleproject 4.0.0: GitHub old/name (release.yml) -> GitHub pypa/sampleproject (release.yml) (re-run with --accept sampleproject if expected)
```

Use `--baseline PATH|git:REF|none` to choose the baseline, and
`--accept NAME` once you have confirmed a move is legitimate (a repository
transfer, a renamed workflow).

### Useful options

- `--format text|json|markdown|github`: `github` writes workflow annotations
  and a job summary.
- `--strict` (verify, diff): also fail on packages with no pinned identity.
- `--check` (pin): write nothing; exit 1 if the lockfile is missing pins.
- `--ignore NAME`: skip a package.
- `--offline`: use the Sigstore trust root bundled with sigstore-python
  instead of fetching it, for restricted networks.

Exit codes: 0 passed, 1 a check failed, 2 the lockfile could not be read.

## GitHub Action

```yaml
- uses: actions/checkout@v4
- uses: ErenYeager1836/lockattest@v0.1.0
  with:
    lockfile: pylock.toml
    # verify (default), pin-check, or diff
    command: verify
```

In pull requests, `command: diff` compares against the base branch and fails
on a changed or dropped publisher, offline.

## What it catches, and what it doesn't

Once a package is pinned, lockattest catches a release uploaded without the
pinned workflow's attestation (a stolen API token, a laptop upload), a release
from a different repository or workflow, an extra unattested file added to a
release, a forged or misapplied attestation, and a mirror serving a file whose
hash differs from the lockfile.

It does not catch a compromise *inside* the pinned workflow (the attestation
is then genuine), and the first pin of a package is trust on first use. About
half of a typical dependency tree has no attestations yet; `--strict` shows
them. See [docs/DESIGN.md](docs/DESIGN.md) for the full threat model and
design.

## How it works

For each locked file, lockattest reads the project's PEP 691 JSON simple page
from the lockfile's `index`, follows the file's PEP 740 `provenance` URL, and
verifies each attestation with Sigstore (via `pypi-attestations`) against the
file's sha256 and the publisher identity. Only the fields the certificate
proves (for GitHub: repository and workflow) decide whether two identities are
the same; the GitHub environment is recorded but not compared.

Files with no provenance in an otherwise attested release are recorded under
`[packages.tool.lockattest] unattested`, so they are accepted by name and a
growing list shows up in `diff`.

## License

Apache-2.0.
