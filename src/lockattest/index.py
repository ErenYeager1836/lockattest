"""Fetching provenance from a PEP 740 index.

Provenance is found the standard way: the project's PEP 691 JSON simple page
lists each file, and a PEP 740 index adds a ``provenance`` URL to every file
that has attestations. This works for pypi.org, test.pypi.org and any mirror
or proxy that passes the key through.
"""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Protocol

from pydantic import ValidationError
from pypi_attestations import Provenance

from . import __version__
from .lock import LockedFile, LockedPackage, normalize_name

SIMPLE_JSON = "application/vnd.pypi.simple.v1+json"
USER_AGENT = f"lockattest/{__version__}"


class FetchError(Exception):
    """The index could not be reached or answered with an error."""


class Fetcher(Protocol):
    def get_json(self, url: str, accept: str) -> Any | None:
        """Return the decoded JSON body, ``None`` on 404, raise FetchError otherwise."""


class HttpFetcher:
    """urllib-based fetcher with retries; honours HTTPS_PROXY and SSL_CERT_FILE."""

    def __init__(self, timeout: float = 30.0, retries: int = 3) -> None:
        self.timeout = timeout
        self.retries = retries

    def get_json(self, url: str, accept: str) -> Any | None:
        req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": USER_AGENT})
        delay = 0.5
        last: Exception | None = None
        for attempt in range(self.retries + 1):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    return json.loads(resp.read())
            except urllib.error.HTTPError as exc:
                if exc.code in (404, 410):
                    return None
                last = exc
                if exc.code < 500 and exc.code != 429:
                    break
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last = exc
            except json.JSONDecodeError as exc:
                raise FetchError(f"{url}: invalid JSON: {exc}") from exc
            if attempt < self.retries:
                time.sleep(delay)
                delay *= 2
        raise FetchError(f"{url}: {last}")


class Index:
    """Looks up provenance for locked files, caching simple pages per project."""

    def __init__(self, fetcher: Fetcher | None = None) -> None:
        self.fetcher = fetcher or HttpFetcher()
        self._pages: dict[str, dict[str, dict[str, Any]] | None] = {}
        self._locks: dict[str, threading.Lock] = {}
        self._guard = threading.Lock()

    def _project_files(self, index: str, project: str) -> dict[str, dict[str, Any]] | None:
        url = f"{index.rstrip('/')}/{normalize_name(project)}/"
        with self._guard:
            lock = self._locks.setdefault(url, threading.Lock())
        with lock:
            if url not in self._pages:
                page = self.fetcher.get_json(url, SIMPLE_JSON)
                if page is None:
                    self._pages[url] = None
                else:
                    if not isinstance(page, dict) or "files" not in page:
                        raise FetchError(f"{url}: not a PEP 691 JSON simple page")
                    self._pages[url] = {f["filename"]: f for f in page["files"]}
            return self._pages[url]

    def provenance(self, package: LockedPackage, file: LockedFile) -> Provenance | None:
        """The file's provenance, or ``None`` if the index has none for it.

        Raises FetchError if the index or the file cannot be found at all.
        """
        if not package.index:
            raise FetchError(f"{package.label}: no index recorded in the lockfile")
        files = self._project_files(package.index, package.name)
        if files is None:
            raise FetchError(f"{package.label}: project not found on {package.index}")
        entry = files.get(file.filename)
        if entry is None:
            raise FetchError(f"{file.filename}: not listed on {package.index}")
        listed = (entry.get("hashes") or {}).get("sha256")
        if file.sha256 and listed and listed.lower() != file.sha256:
            raise FetchError(
                f"{file.filename}: index lists sha256 {listed}, lockfile has {file.sha256}"
            )
        url = entry.get("provenance")
        if not url:
            return None
        body = self.fetcher.get_json(url, "application/json")
        if body is None:
            return None
        try:
            return Provenance.model_validate(body)
        except ValidationError as exc:
            raise FetchError(f"{url}: malformed provenance: {exc}") from exc
