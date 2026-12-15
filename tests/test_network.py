"""Live checks against pypi.org; run with -m network."""

import pytest
from conftest import LOCK, SAMPLE_ID

from lockattest import check
from lockattest.index import Index
from lockattest.lock import Lockfile

pytestmark = pytest.mark.network


def test_live_pin_and_verify():
    lock = Lockfile(LOCK)
    index = Index()
    rep = check.pin(lock, index)
    assert not rep.failed(), rep.findings
    assert lock.by_name()["sampleproject"].identities == [SAMPLE_ID]
    rep = check.verify(Lockfile(lock.dumps()), Index())
    assert not rep.failed(), rep.findings
    assert rep.counts()["ok"] == 2
