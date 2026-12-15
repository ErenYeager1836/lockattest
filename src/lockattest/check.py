"""The three operations: pin, verify and diff."""

from __future__ import annotations

import enum
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from pypi_attestations import AttestationError, Distribution, Provenance

from . import identity as ident
from .index import FetchError, Index
from .lock import LockedFile, LockedPackage, Lockfile


class Status(enum.StrEnum):
    # verify, per file
    OK = "ok"  # attested by a pinned identity
    UNPINNED = "unpinned"  # attested, but the lockfile pins no identity for the package
    UNATTESTED = "unattested"  # no provenance and none expected
    KNOWN_UNATTESTED = "known-unattested"  # listed in tool.lockattest.unattested at pin time
    LOST = "lost"  # identity pinned, but this file has no provenance
    MISMATCH = "mismatch"  # attested, but by an identity that is not pinned
    INVALID = "invalid"  # provenance present but no attestation verifies
    NO_HASH = "no-hash"  # lockfile has no sha256 for the file
    ERROR = "error"  # index unreachable, file missing from index, hash disagreement
    SKIPPED = "skipped"  # not from an index (vcs, directory, archive) or --ignore
    # diff / pin, per package
    PINNED = "pinned"  # identity newly recorded
    UNCHANGED = "unchanged"
    CHANGED = "changed"  # identity differs from the baseline
    DROPPED = "dropped"  # baseline pinned an identity, now none
    NEW_UNPINNED = "new-unpinned"  # package without identity (new, or never pinned)
    MORE_UNATTESTED = "more-unattested"  # unattested-file list grew


FAILURES = {
    Status.LOST,
    Status.MISMATCH,
    Status.INVALID,
    Status.NO_HASH,
    Status.ERROR,
    Status.CHANGED,
    Status.DROPPED,
}
STRICT_FAILURES = FAILURES | {Status.UNPINNED, Status.UNATTESTED, Status.NEW_UNPINNED}


@dataclass
class Finding:
    package: str
    version: str | None
    status: Status
    detail: str
    filename: str | None = None
    identities: list[dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "package": self.package,
            "version": self.version,
            "file": self.filename,
            "status": self.status.value,
            "detail": self.detail,
            "identities": self.identities,
        }


@dataclass
class Report:
    command: str
    findings: list[Finding] = field(default_factory=list)
    changed_file: bool = False

    def failed(self, strict: bool = False) -> bool:
        bad = STRICT_FAILURES if strict else FAILURES
        return any(f.status in bad for f in self.findings)

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.status.value] = out.get(f.status.value, 0) + 1
        return dict(sorted(out.items()))


# --------------------------------------------------------------------------- #
# Attestation checks


@dataclass
class FileEvidence:
    """What the index says about one file, after cryptographic verification."""

    file: LockedFile
    provenance: bool = False
    valid: list[dict[str, Any]] = field(default_factory=list)  # identities that verify
    errors: list[str] = field(default_factory=list)
    fetch_error: str | None = None


Verifier = Callable[[Any, Any, Distribution], None]


class TrustRootError(Exception):
    """Sigstore's trust root could not be loaded or refreshed."""


def _sigstore_verify(offline: bool) -> Verifier:
    """A verifier that refreshes Sigstore's trust root at most once.

    pypi-attestations builds a new sigstore Verifier for every attestation, and
    an online Verifier refreshes the TUF metadata each time. Done from several
    threads at once, those refreshes race on the same cache directory. So the
    refresh happens here, once, and every verification then runs offline
    against the freshly updated cache.
    """
    if not offline:
        from sigstore.errors import Error as SigstoreError
        from sigstore.verify import Verifier as SigstoreVerifier

        try:
            SigstoreVerifier.production(offline=False)
        except SigstoreError as exc:
            raise TrustRootError(
                f"cannot refresh Sigstore's trust root ({exc}); "
                "use --offline to rely on the bundled one"
            ) from exc

    def run(attestation: Any, publisher: Any, dist: Distribution) -> None:
        attestation.verify(publisher, dist, offline=True)

    return run


def _evidence(
    index: Index,
    package: LockedPackage,
    file: LockedFile,
    verify: Verifier,
    candidates: list[dict[str, Any]] | None,
) -> FileEvidence:
    """Fetch and verify one file's provenance.

    With ``candidates`` (the pinned identities) every attestation is checked
    against each of them. Without, each attestation is checked against the
    publisher the index claims for it, so a claim is never recorded unless the
    Sigstore certificate backs it.
    """
    ev = FileEvidence(file)
    if not file.sha256:
        return ev
    try:
        prov: Provenance | None = index.provenance(package, file)
    except FetchError as exc:
        ev.fetch_error = str(exc)
        return ev
    if prov is None:
        return ev
    ev.provenance = True
    dist = Distribution(name=file.filename, digest=file.sha256)
    for bundle in prov.attestation_bundles:
        claimed = ident.from_publisher(bundle.publisher)
        for att in bundle.attestations:
            targets = candidates if candidates is not None else [claimed]
            matched = False
            for target in targets:
                try:
                    publisher = ident.to_publisher(target)
                except ident.UnsupportedIdentity as exc:
                    ev.errors.append(str(exc))
                    continue
                try:
                    verify(att, publisher, dist)
                except AttestationError as exc:
                    ev.errors.append(f"{ident.describe(target)}: {exc}")
                    continue
                ev.valid.append(target)
                matched = True
            if candidates is not None and not matched:
                # Record who the index says signed it, for the report.
                try:
                    verify(att, ident.to_publisher(claimed), dist)
                    ev.errors.append(f"attested by {ident.describe(claimed)}")
                except (AttestationError, ident.UnsupportedIdentity) as exc:
                    ev.errors.append(f"claimed {ident.describe(claimed)}, invalid: {exc}")
    ev.valid = ident.dedupe(ev.valid)
    return ev


def _gather(
    index: Index,
    packages: Iterable[LockedPackage],
    verify: Verifier,
    pinned: bool,
    jobs: int,
) -> dict[tuple[str, str], FileEvidence]:
    tasks = []
    for pkg in packages:
        for f in pkg.files:
            tasks.append((pkg, f))

    def work(item: tuple[LockedPackage, LockedFile]) -> tuple[tuple[str, str], FileEvidence]:
        pkg, f = item
        cands = pkg.identities if pinned else None
        return (pkg.key, f.filename), _evidence(index, pkg, f, verify, cands)

    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        return dict(pool.map(work, tasks))


def _checked(lock: Lockfile, ignore: set[str]) -> tuple[list[LockedPackage], list[Finding]]:
    keep, skipped = [], []
    for pkg in lock.packages:
        if pkg.key in ignore:
            skipped.append(Finding(pkg.name, pkg.version, Status.SKIPPED, "ignored"))
        elif pkg.source != "index":
            skipped.append(
                Finding(pkg.name, pkg.version, Status.SKIPPED, f"{pkg.source} source, no index")
            )
        elif not pkg.files:
            skipped.append(Finding(pkg.name, pkg.version, Status.SKIPPED, "no files locked"))
        else:
            keep.append(pkg)
    return keep, skipped


# --------------------------------------------------------------------------- #
# verify


def verify(
    lock: Lockfile,
    index: Index,
    *,
    offline: bool = False,
    jobs: int = 8,
    ignore: Iterable[str] = (),
    verifier: Verifier | None = None,
) -> Report:
    """Check every locked file against the identities pinned in the lockfile."""
    from .lock import normalize_name

    report = Report("verify")
    packages, skipped = _checked(lock, {normalize_name(i) for i in ignore})
    report.findings.extend(skipped)
    run = verifier or _sigstore_verify(offline)

    pinned_pkgs = [p for p in packages if p.identities]
    open_pkgs = [p for p in packages if not p.identities]
    evidence = _gather(index, pinned_pkgs, run, True, jobs)
    evidence.update(_gather(index, open_pkgs, run, False, jobs))

    for pkg in packages:
        for f in pkg.files:
            ev = evidence[(pkg.key, f.filename)]
            report.findings.append(_judge(pkg, f, ev))
    return report


def _judge(pkg: LockedPackage, f: LockedFile, ev: FileEvidence) -> Finding:
    def finding(status: Status, detail: str, ids: list[dict[str, Any]] | None = None) -> Finding:
        return Finding(pkg.name, pkg.version, status, detail, f.filename, ids or [])

    if not f.sha256:
        if pkg.identities:
            return finding(Status.NO_HASH, "lockfile records no sha256 for this file")
        return finding(Status.UNATTESTED, "no sha256 in lockfile; nothing to verify")
    if ev.fetch_error:
        return finding(Status.ERROR, ev.fetch_error)
    if pkg.identities:
        if ev.valid:
            return finding(Status.OK, ident.describe_all(ev.valid), ev.valid)
        if not ev.provenance:
            if f.filename in pkg.unattested:
                return finding(Status.KNOWN_UNATTESTED, "had no provenance when pinned")
            return finding(
                Status.LOST,
                f"no provenance, but {ident.describe_all(pkg.identities)} is pinned",
            )
        attested = [e for e in ev.errors if e.startswith("attested by ")]
        if attested:
            return finding(
                Status.MISMATCH,
                f"{attested[0]}; pinned {ident.describe_all(pkg.identities)}",
            )
        return finding(Status.INVALID, "; ".join(ev.errors) or "no attestation verifies")
    if ev.valid:
        return finding(Status.UNPINNED, ident.describe_all(ev.valid), ev.valid)
    if ev.provenance:
        return finding(Status.INVALID, "; ".join(ev.errors) or "no attestation verifies")
    return finding(Status.UNATTESTED, "no provenance on the index")


# --------------------------------------------------------------------------- #
# diff


def diff(base: Lockfile | None, head: Lockfile) -> Report:
    """Compare pinned identities between two lockfiles, offline.

    Identities follow a package across versions: a version bump that keeps the
    same publisher is fine; a different publisher, or a pin that disappears,
    is reported.
    """
    report = Report("diff")
    before = base.by_name() if base else {}
    for pkg in head.packages:
        if pkg.source != "index":
            continue
        old = before.get(pkg.key)
        report.findings.append(_compare(old, pkg))
    return report


def _compare(old: LockedPackage | None, new: LockedPackage) -> Finding:
    name, version = new.name, new.version
    new_ids = new.identities or []
    old_ids = (old.identities or []) if old else []
    if old_ids and not new_ids:
        return Finding(
            name, version, Status.DROPPED, f"was pinned to {ident.describe_all(old_ids)}", None
        )
    if old_ids and new_ids and not ident.same_set(old_ids, new_ids):
        return Finding(
            name,
            version,
            Status.CHANGED,
            f"{ident.describe_all(old_ids)} -> {ident.describe_all(new_ids)}",
            None,
            new_ids,
        )
    if not new_ids:
        return Finding(name, version, Status.NEW_UNPINNED, "no identity pinned")
    if old and new.unattested - old.unattested and old.version == new.version:
        grown = sorted(new.unattested - old.unattested)
        return Finding(
            name, version, Status.MORE_UNATTESTED, "newly unattested: " + ", ".join(grown)
        )
    if not old_ids:
        return Finding(name, version, Status.PINNED, ident.describe_all(new_ids), None, new_ids)
    return Finding(name, version, Status.UNCHANGED, ident.describe_all(new_ids), None, new_ids)


# --------------------------------------------------------------------------- #
# pin


def pin(
    lock: Lockfile,
    index: Index,
    *,
    baseline: Lockfile | None = None,
    accept: Iterable[str] = (),
    offline: bool = False,
    jobs: int = 8,
    ignore: Iterable[str] = (),
    verifier: Verifier | None = None,
) -> Report:
    """Record verified publisher identities in the lockfile (in memory).

    Identities already in the lockfile, or in ``baseline`` (normally the
    committed version of the file), are trusted over what the index says now:
    a package whose publisher changed is reported as CHANGED and left
    unpinned unless its name is in ``accept``.
    """
    from .lock import normalize_name

    report = Report("pin")
    accepted = {normalize_name(a) for a in accept}
    packages, skipped = _checked(lock, {normalize_name(i) for i in ignore})
    report.findings.extend(skipped)
    run = verifier or _sigstore_verify(offline)
    evidence = _gather(index, packages, run, False, jobs)
    known = baseline.by_name() if baseline else {}

    for pkg in packages:
        evs = [evidence[(pkg.key, f.filename)] for f in pkg.files]
        errors = [e.fetch_error for e in evs if e.fetch_error]
        if errors:
            report.findings.append(Finding(pkg.name, pkg.version, Status.ERROR, errors[0]))
            continue
        bad = [e for e in evs if e.provenance and not e.valid]
        if bad:
            report.findings.append(
                Finding(
                    pkg.name,
                    pkg.version,
                    Status.INVALID,
                    f"{bad[0].file.filename}: " + ("; ".join(bad[0].errors) or "does not verify"),
                    bad[0].file.filename,
                )
            )
            continue
        found = ident.dedupe([i for e in evs for i in e.valid])
        unattested = {e.file.filename for e in evs if not e.provenance and e.file.sha256}
        prior = pkg.identities or (known[pkg.key].identities if pkg.key in known else None)

        if not found:
            if prior:
                report.findings.append(
                    Finding(
                        pkg.name,
                        pkg.version,
                        Status.DROPPED,
                        f"no file has provenance now; was {ident.describe_all(prior)}",
                    )
                )
            else:
                report.findings.append(
                    Finding(pkg.name, pkg.version, Status.NEW_UNPINNED, "no provenance on index")
                )
            continue
        if prior and not ident.same_set(prior, found) and pkg.key not in accepted:
            report.findings.append(
                Finding(
                    pkg.name,
                    pkg.version,
                    Status.CHANGED,
                    f"{ident.describe_all(prior)} -> {ident.describe_all(found)}"
                    f" (re-run with --accept {pkg.name} if expected)",
                    None,
                    found,
                )
            )
            continue

        before_ids, before_un = pkg.identities, set(pkg.unattested)
        lock.set_identities(pkg, found, unattested)
        if not (before_ids and ident.same_set(before_ids, found)) or before_un != unattested:
            report.changed_file = True
        status = Status.UNCHANGED if prior and ident.same_set(prior, found) else Status.PINNED
        detail = ident.describe_all(found)
        if unattested:
            detail += f" ({len(unattested)} of {len(pkg.files)} files unattested)"
        report.findings.append(Finding(pkg.name, pkg.version, status, detail, None, found))
    return report
