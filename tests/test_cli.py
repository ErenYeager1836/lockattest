import json
import subprocess

import pytest
from conftest import LOCK, SAMPLE_WHL

from lockattest.cli import main
from lockattest.lock import Lockfile


@pytest.fixture
def repo(tmp_path, monkeypatch):
    def git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

    git("init", "-q", "-b", "main")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "t")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pylock.toml").write_text(LOCK)
    git("add", "pylock.toml")
    git("commit", "-q", "-m", "lock")
    return tmp_path, git


def run(capsys, fetcher, *argv):
    code = main(list(argv), fetcher=fetcher)
    return code, capsys.readouterr()


def test_pin_writes_in_place_and_check_mode(repo, fetcher, capsys):
    path, git = repo
    code, out = run(capsys, fetcher, "pin", "--offline", "--check")
    assert code == 1  # would change
    assert "attestation-identities" not in (path / "pylock.toml").read_text()

    code, out = run(capsys, fetcher, "pin", "--offline")
    assert code == 0, out.out
    assert "pinned" in out.out
    assert Lockfile.load(path / "pylock.toml").by_name()["sampleproject"].identities

    code, out = run(capsys, fetcher, "pin", "--offline", "--check")
    assert code == 0


def test_pin_uses_committed_file_as_baseline(repo, fetcher, capsys):
    path, git = repo
    run(capsys, fetcher, "pin", "--offline")
    text = (path / "pylock.toml").read_text().replace("pypa/sampleproject", "old/name")
    (path / "pylock.toml").write_text(text)
    git("commit", "-qam", "pinned")
    (path / "pylock.toml").write_text(LOCK)  # re-export drops the pins
    code, out = run(capsys, fetcher, "pin", "--offline")
    assert code == 1
    assert "changed" in out.out and "old/name" in out.out
    code, out = run(capsys, fetcher, "pin", "--offline", "--baseline", "none")
    assert code == 0


def test_verify_json_and_github(repo, fetcher, capsys, tmp_path, monkeypatch):
    run(capsys, fetcher, "pin", "--offline")
    code, out = run(capsys, fetcher, "verify", "--offline", "--format", "json")
    data = json.loads(out.out)
    assert code == 0 and data["passed"] and data["counts"]["ok"] == 2

    code, out = run(capsys, fetcher, "verify", "--offline", "--strict", "--format", "json")
    assert code == 1 and not json.loads(out.out)["passed"]

    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    text = (repo[0] / "pylock.toml").read_text().replace("pypa/sampleproject", "evil/x")
    (repo[0] / "pylock.toml").write_text(text)
    code, out = run(capsys, fetcher, "verify", "--offline", "--format", "github")
    assert code == 1
    want = f"::error file=pylock.toml,title=lockattest mismatch::sampleproject 4.0.0 {SAMPLE_WHL}"
    assert want in out.out
    assert "| :x: | sampleproject" in summary.read_text()


def test_diff_against_git_ref(repo, fetcher, capsys):
    path, git = repo
    run(capsys, fetcher, "pin", "--offline")
    git("commit", "-qam", "pinned")
    code, out = run(capsys, fetcher, "diff", "git:HEAD", "pylock.toml")
    assert code == 0
    (path / "pylock.toml").write_text(LOCK)
    code, out = run(capsys, fetcher, "diff", "git:HEAD", "--format", "markdown")
    assert code == 1 and "dropped" in out.out
    code, out = run(capsys, fetcher, "diff", "git:HEAD:pylock.toml", "pylock.toml")
    assert code == 1


def test_usage_errors(tmp_path, capsys, fetcher):
    bad = tmp_path / "x.toml"
    bad.write_text("[project]\n")
    assert main(["verify", str(bad)], fetcher=fetcher) == 2
    assert main(["verify", str(tmp_path / "missing.toml")], fetcher=fetcher) == 2
    assert main(["diff", "git:nope", str(bad)], fetcher=fetcher) == 2


def test_diff_when_base_lacks_the_file(repo, fetcher, capsys):
    path, git = repo
    (path / "other.toml").write_text(LOCK)
    code, out = run(capsys, fetcher, "diff", "git:HEAD", "other.toml")
    assert code == 0 and "new-unpinned" in out.out
