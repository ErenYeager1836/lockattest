import copy
import json
import logging
from pathlib import Path

import pytest

from lockattest.index import Index
from lockattest.lock import Lockfile

DATA = Path(__file__).parent / "data"
HTTP = DATA / "http"

SAMPLE_WHL = "sampleproject-4.0.0-py3-none-any.whl"
SAMPLE_SDIST = "sampleproject-4.0.0.tar.gz"
SAMPLE_WHL_SHA = "c23e447ea90d796d1e645c35c4b2de125040add12a845825546f91c93f391b6b"
SAMPLE_SDIST_SHA = "0ace7980f82c5815ede4cd7bf9f6693684cec2ae47b9b7ade9add533b8627c6b"
SAMPLE_SIMPLE = "https://pypi.org/simple/sampleproject/"
SAMPLE_WHL_PROV = f"https://pypi.org/integrity/sampleproject/4.0.0/{SAMPLE_WHL}/provenance"
SAMPLE_ID = {"kind": "GitHub", "repository": "pypa/sampleproject", "workflow": "release.yml"}

LOCK = (DATA / "pylock.toml").read_text()


class FixtureFetcher:
    """Serves recorded responses; ``overrides`` replaces or removes (None) URLs."""

    def __init__(self):
        self.routes = json.loads((HTTP / "index.json").read_text())
        self.overrides = {}
        self.calls = []

    def body(self, url):
        return copy.deepcopy(json.loads((HTTP / self.routes[url]).read_text()))

    def get_json(self, url, accept):
        self.calls.append(url)
        if url in self.overrides:
            return copy.deepcopy(self.overrides[url])
        if url not in self.routes:
            return None
        return self.body(url)


@pytest.fixture(autouse=True)
def _quiet_sigstore():
    logging.getLogger("sigstore").setLevel(logging.ERROR)


@pytest.fixture
def fetcher():
    return FixtureFetcher()


@pytest.fixture
def index(fetcher):
    return Index(fetcher)


@pytest.fixture
def lock():
    return Lockfile(LOCK)


@pytest.fixture
def lock_text():
    return LOCK
