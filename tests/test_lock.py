import pytest
from conftest import LOCK, SAMPLE_ID, SAMPLE_SDIST, SAMPLE_WHL, SAMPLE_WHL_SHA

from lockattest.lock import PYPI_SIMPLE, LockError, Lockfile


def test_reads_packages(lock):
    names = [p.name for p in lock.packages]
    assert names == ["mdurl", "sampleproject", "mylib"]
    sample = lock.by_name()["sampleproject"]
    assert [f.filename for f in sample.files] == [SAMPLE_SDIST, SAMPLE_WHL]
    assert sample.files[1].sha256 == SAMPLE_WHL_SHA
    assert sample.index == PYPI_SIMPLE
    assert sample.identities is None
    assert lock.by_name()["mylib"].source == "vcs"


def test_index_guessed_from_pypi_file_host():
    text = LOCK.replace('index = "https://pypi.org/simple"\n', "")
    lock = Lockfile(text)
    assert lock.by_name()["sampleproject"].index == PYPI_SIMPLE


def test_filename_prefers_name_key():
    text = LOCK.replace(
        'wheels = [{ url = "https://files.pythonhosted.org/packages/d7',
        'wheels = [{ name = "custom.whl", url = "https://files.pythonhosted.org/packages/d7',
    )
    assert Lockfile(text).by_name()["sampleproject"].files[1].filename == "custom.whl"


def test_set_identities_round_trip_preserves_document(lock):
    sample = lock.by_name()["sampleproject"]
    lock.set_identities(sample, [SAMPLE_ID], {SAMPLE_SDIST})
    out = lock.dumps()
    assert out.startswith("# A lockfile as `uv export")
    # Everything that was there is still there, in order.
    original = [line for line in LOCK.splitlines() if line]
    remaining = iter(out.splitlines())
    assert all(any(line == r for r in remaining) for line in original)
    again = Lockfile(out).by_name()["sampleproject"]
    assert again.identities == [SAMPLE_ID]
    assert again.unattested == {SAMPLE_SDIST}

    lock.set_identities(sample, None, None)
    cleared = Lockfile(lock.dumps()).by_name()["sampleproject"]
    assert cleared.identities is None and cleared.unattested == set()
    assert "tool" not in lock.dumps().split('name = "sampleproject"')[1]


@pytest.mark.parametrize(
    "text, message",
    [
        ("not toml = = =", "not valid TOML"),
        ("[project]\nname='x'\n", "missing lock-version"),
        ('lock-version = "2.0"\n', "unsupported lock-version"),
    ],
)
def test_rejects_non_lockfiles(text, message):
    with pytest.raises(LockError, match=message):
        Lockfile(text)
