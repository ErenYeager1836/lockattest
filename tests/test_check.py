"""pin / verify / diff against recorded PyPI responses and real Sigstore verification."""

import base64

import pytest
from conftest import (
    LOCK,
    SAMPLE_ID,
    SAMPLE_SDIST,
    SAMPLE_SIMPLE,
    SAMPLE_WHL,
    SAMPLE_WHL_PROV,
)

from lockattest import check
from lockattest.check import Status
from lockattest.index import Index
from lockattest.lock import Lockfile

EVIL = {"kind": "GitHub", "repository": "attacker/sampleproject", "workflow": "release.yml"}


def statuses(report, package=None):
    return {
        (f.package, f.filename): f.status
        for f in report.findings
        if package is None or f.package == package
    }


def pinned_lock(index, **kw):
    lock = Lockfile(LOCK)
    rep = check.pin(lock, Index(index.fetcher), offline=True, **kw)  # own simple-page cache
    assert not rep.failed()
    return Lockfile(lock.dumps())


# --------------------------------------------------------------------------- pin


def test_pin_records_verified_identity(lock, index):
    rep = check.pin(lock, index, offline=True)
    assert rep.changed_file and not rep.failed()
    by = {f.package: f for f in rep.findings}
    assert by["sampleproject"].status is Status.PINNED
    assert by["mdurl"].status is Status.NEW_UNPINNED
    assert by["mylib"].status is Status.SKIPPED
    again = Lockfile(lock.dumps()).by_name()
    assert again["sampleproject"].identities == [SAMPLE_ID]
    assert again["mdurl"].identities is None


def test_pin_is_idempotent(index):
    lock = pinned_lock(index)
    rep = check.pin(lock, index, offline=True)
    assert not rep.changed_file
    assert statuses(rep, "sampleproject")[("sampleproject", None)] is Status.UNCHANGED


def test_pin_refuses_changed_publisher_against_baseline(index):
    baseline = pinned_lock(index)
    baseline.set_identities(baseline.by_name()["sampleproject"], [EVIL])
    fresh = Lockfile(LOCK)  # as re-exported by uv: no identities
    rep = check.pin(fresh, index, baseline=baseline, offline=True)
    assert rep.failed()
    f = next(f for f in rep.findings if f.package == "sampleproject")
    assert f.status is Status.CHANGED
    assert "attacker/sampleproject" in f.detail and "--accept sampleproject" in f.detail
    assert fresh.by_name()["sampleproject"].identities is None  # not written

    rep = check.pin(fresh, index, baseline=baseline, offline=True, accept=["SampleProject"])
    assert not rep.failed()
    assert fresh.by_name()["sampleproject"].identities == [SAMPLE_ID]


def test_pin_keeps_identity_across_re_export(index):
    baseline = pinned_lock(index)
    fresh = Lockfile(LOCK)
    rep = check.pin(fresh, index, baseline=baseline, offline=True)
    assert not rep.failed()
    assert statuses(rep, "sampleproject")[("sampleproject", None)] is Status.UNCHANGED
    assert fresh.by_name()["sampleproject"].identities == [SAMPLE_ID]


def test_pin_reports_provenance_dropped(index, fetcher):
    baseline = pinned_lock(index)
    page = fetcher.body(SAMPLE_SIMPLE)
    for f in page["files"]:
        f["provenance"] = None
    fetcher.overrides[SAMPLE_SIMPLE] = page
    rep = check.pin(Lockfile(LOCK), index, baseline=baseline, offline=True)
    assert statuses(rep, "sampleproject")[("sampleproject", None)] is Status.DROPPED
    assert rep.failed()


def test_pin_records_partially_attested_files(index, fetcher):
    page = fetcher.body(SAMPLE_SIMPLE)
    for f in page["files"]:
        if f["filename"] == SAMPLE_SDIST:
            f["provenance"] = None
    fetcher.overrides[SAMPLE_SIMPLE] = page
    lock = Lockfile(LOCK)
    rep = check.pin(lock, index, offline=True)
    sample = next(f for f in rep.findings if f.package == "sampleproject")
    assert "1 of 2 files unattested" in sample.detail
    assert Lockfile(lock.dumps()).by_name()["sampleproject"].unattested == {SAMPLE_SDIST}

    # verify accepts the file that was unattested at pin time
    rep = check.verify(Lockfile(lock.dumps()), index, offline=True)
    assert statuses(rep, "sampleproject")[("sampleproject", SAMPLE_SDIST)] is (
        Status.KNOWN_UNATTESTED
    )
    assert not rep.failed()


def test_pin_never_records_an_unverifiable_claim(index, fetcher):
    body = fetcher.body(SAMPLE_WHL_PROV)
    body["attestation_bundles"][0]["publisher"]["repository"] = "attacker/sampleproject"
    fetcher.overrides[SAMPLE_WHL_PROV] = body
    lock = Lockfile(LOCK)
    rep = check.pin(lock, index, offline=True)
    f = next(f for f in rep.findings if f.package == "sampleproject")
    assert f.status is Status.INVALID
    assert lock.by_name()["sampleproject"].identities is None


# ------------------------------------------------------------------------ verify


def test_verify_passes_after_pin(index):
    rep = check.verify(pinned_lock(index), index, offline=True)
    st = statuses(rep)
    assert st[("sampleproject", SAMPLE_WHL)] is Status.OK
    assert st[("sampleproject", SAMPLE_SDIST)] is Status.OK
    assert st[("mdurl", "mdurl-0.1.2.tar.gz")] is Status.UNATTESTED
    assert not rep.failed()
    assert rep.failed(strict=True)  # mdurl has no pin


def test_verify_unpinned_lock_reports_attestation(lock, index):
    rep = check.verify(lock, index, offline=True)
    f = next(f for f in rep.findings if f.filename == SAMPLE_WHL)
    assert f.status is Status.UNPINNED and f.identities == [SAMPLE_ID]
    assert not rep.failed()


def test_verify_detects_publisher_mismatch(index):
    lock = pinned_lock(index)
    lock.set_identities(lock.by_name()["sampleproject"], [EVIL])
    rep = check.verify(Lockfile(lock.dumps()), index, offline=True)
    f = next(f for f in rep.findings if f.filename == SAMPLE_WHL)
    assert f.status is Status.MISMATCH
    assert "attested by GitHub pypa/sampleproject" in f.detail
    assert rep.failed()


def test_verify_detects_lost_provenance(index, fetcher):
    lock = pinned_lock(index)
    page = fetcher.body(SAMPLE_SIMPLE)
    for f in page["files"]:
        if f["filename"] == SAMPLE_WHL:
            f["provenance"] = None
    fetcher.overrides[SAMPLE_SIMPLE] = page
    rep = check.verify(lock, index, offline=True)
    assert statuses(rep)[("sampleproject", SAMPLE_WHL)] is Status.LOST
    assert rep.failed()


def test_verify_detects_tampered_signature(index, fetcher):
    lock = pinned_lock(index)
    body = fetcher.body(SAMPLE_WHL_PROV)
    env = body["attestation_bundles"][0]["attestations"][0]["envelope"]
    sig = bytearray(base64.b64decode(env["signature"]))
    sig[10] ^= 0xFF
    env["signature"] = base64.b64encode(bytes(sig)).decode()
    fetcher.overrides[SAMPLE_WHL_PROV] = body
    rep = check.verify(lock, index, offline=True)
    assert statuses(rep)[("sampleproject", SAMPLE_WHL)] is Status.INVALID


def test_verify_detects_attestation_for_other_file(index, fetcher):
    """An attestation is only good for the exact sha256 in the lockfile."""
    lock = pinned_lock(index)
    sdist_prov = SAMPLE_WHL_PROV.replace(SAMPLE_WHL, SAMPLE_SDIST)
    fetcher.overrides[SAMPLE_WHL_PROV] = fetcher.body(sdist_prov)
    rep = check.verify(lock, index, offline=True)
    assert statuses(rep)[("sampleproject", SAMPLE_WHL)] is Status.INVALID


def test_verify_errors_when_index_hash_differs(index, fetcher):
    lock = pinned_lock(index)
    page = fetcher.body(SAMPLE_SIMPLE)
    for f in page["files"]:
        f["hashes"]["sha256"] = "0" * 64
    fetcher.overrides[SAMPLE_SIMPLE] = page
    rep = check.verify(lock, index, offline=True)
    f = next(f for f in rep.findings if f.filename == SAMPLE_WHL)
    assert f.status is Status.ERROR and "index lists sha256" in f.detail


def test_verify_errors_when_project_missing(index, fetcher):
    lock = pinned_lock(index)
    fetcher.overrides[SAMPLE_SIMPLE] = None
    rep = check.verify(lock, index, offline=True)
    assert statuses(rep)[("sampleproject", SAMPLE_WHL)] is Status.ERROR


def test_verify_requires_hash_when_pinned(index):
    text = pinned_lock(index).dumps()
    text = text.replace(
        'hashes = { sha256 = "c23e447ea90d796d1e645c35c4b2de125040add12a845825546f91c93f391b6b" }',
        "hashes = {}",
    )
    rep = check.verify(Lockfile(text), index, offline=True)
    assert statuses(rep)[("sampleproject", SAMPLE_WHL)] is Status.NO_HASH


def test_verify_ignore(index):
    lock = pinned_lock(index)
    lock.set_identities(lock.by_name()["sampleproject"], [EVIL])
    rep = check.verify(lock, index, offline=True, ignore=["SampleProject"])
    assert not rep.failed()
    assert statuses(rep)[("sampleproject", None)] is Status.SKIPPED


def test_simple_page_fetched_once_per_project(index, fetcher):
    check.verify(pinned_lock(index), index, offline=True)
    assert fetcher.calls.count(SAMPLE_SIMPLE) == 2  # once for pin, once for verify


# -------------------------------------------------------------------------- diff


def test_diff_classifies_changes(index):
    base = pinned_lock(index)
    head = Lockfile(base.dumps().replace('version = "4.0.0"', 'version = "4.0.1"'))
    rep = check.diff(base, head)
    assert statuses(rep)[("sampleproject", None)] is Status.UNCHANGED  # bump, same publisher
    assert statuses(rep)[("mdurl", None)] is Status.NEW_UNPINNED
    assert not rep.failed() and rep.failed(strict=True)

    head.set_identities(head.by_name()["sampleproject"], [EVIL])
    assert statuses(check.diff(base, head))[("sampleproject", None)] is Status.CHANGED

    head.set_identities(head.by_name()["sampleproject"], None)
    assert statuses(check.diff(base, head))[("sampleproject", None)] is Status.DROPPED

    assert statuses(check.diff(None, base))[("sampleproject", None)] is Status.PINNED


def test_diff_flags_growing_unattested_list(index):
    base = pinned_lock(index)
    head = Lockfile(base.dumps())
    head.set_identities(head.by_name()["sampleproject"], [SAMPLE_ID], {SAMPLE_SDIST})
    rep = check.diff(base, head)
    assert statuses(rep)[("sampleproject", None)] is Status.MORE_UNATTESTED


def test_identity_environment_does_not_decide_sameness():
    from lockattest import identity

    a = dict(SAMPLE_ID, environment="pypi")
    assert identity.same(a, SAMPLE_ID)
    assert not identity.same(a, EVIL)
    assert identity.describe(a) == "GitHub pypa/sampleproject (release.yml) [env pypi]"


@pytest.mark.parametrize(
    "ident",
    [
        {"kind": "GitLab", "repository": "g/p", "workflow_filepath": ".gitlab-ci.yml"},
        {"kind": "Google", "email": "svc@proj.iam.gserviceaccount.com"},
    ],
)
def test_other_publisher_kinds_convert(ident):
    from lockattest import identity

    assert identity.to_publisher(ident).kind == ident["kind"]


def test_unknown_kind_is_reported_not_crashed(index):
    lock = pinned_lock(index)
    lock.set_identities(lock.by_name()["sampleproject"], [{"kind": "Forgejo", "repo": "x/y"}])
    rep = check.verify(lock, index, offline=True)
    f = next(f for f in rep.findings if f.filename == SAMPLE_WHL)
    assert f.status is Status.MISMATCH


def test_trust_root_refreshed_once_then_offline(monkeypatch, index):
    """Refreshing TUF per attestation from parallel threads races on the cache."""
    from sigstore.verify import Verifier as SigstoreVerifier

    calls = []
    real = SigstoreVerifier.production.__func__

    def production(cls, offline=False):
        calls.append(offline)
        return real(cls, offline=True)

    monkeypatch.setattr(SigstoreVerifier, "production", classmethod(production))
    rep = check.pin(Lockfile(LOCK), index, offline=False, jobs=8)
    assert not rep.failed()
    assert calls.count(False) == 1  # one refresh, before any verification
    assert len(calls) > 1 and all(calls[1:])


def test_trust_root_failure_is_reported(monkeypatch, index):
    from sigstore.errors import TUFError
    from sigstore.verify import Verifier as SigstoreVerifier

    def production(cls, offline=False):
        raise TUFError("Failed to refresh TUF metadata")

    monkeypatch.setattr(SigstoreVerifier, "production", classmethod(production))
    with pytest.raises(check.TrustRootError, match="--offline"):
        check.verify(Lockfile(LOCK), index)
