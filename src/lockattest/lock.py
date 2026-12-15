"""Reading and writing pylock.toml (PEP 751) files.

The file is parsed with tomlkit so that writing identities back keeps the
rest of the document (comments, inline tables, key order) byte for byte.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

import tomlkit
from tomlkit.items import AoT, Table

PYPI_SIMPLE = "https://pypi.org/simple"
_PYPI_FILE_HOSTS = {"files.pythonhosted.org"}

IDENTITIES_KEY = "attestation-identities"
TOOL_KEY = "lockattest"
UNATTESTED_KEY = "unattested"


class LockError(Exception):
    """The lockfile cannot be read or is not a pylock.toml file."""


def normalize_name(name: str) -> str:
    """PEP 503 normalized project name."""
    return re.sub(r"[-_.]+", "-", name).lower()


@dataclass(frozen=True)
class LockedFile:
    """One sdist or wheel recorded for a package."""

    filename: str
    url: str | None
    sha256: str | None
    kind: str  # "wheel" or "sdist"


@dataclass
class LockedPackage:
    name: str
    version: str | None
    index: str | None
    files: list[LockedFile]
    identities: list[dict[str, Any]] | None
    unattested: set[str] = field(default_factory=set)
    source: str = "index"  # "index", "vcs", "directory", "archive"
    table: Any = field(default=None, repr=False, compare=False)

    @property
    def key(self) -> str:
        return normalize_name(self.name)

    @property
    def label(self) -> str:
        return f"{self.name} {self.version}" if self.version else self.name


def _filename(entry: dict[str, Any]) -> str | None:
    name = entry.get("name")
    if name:
        return str(name)
    url = entry.get("url") or entry.get("path")
    if not url:
        return None
    return unquote(urlsplit(str(url)).path.rsplit("/", 1)[-1]) or None


def _sha256(entry: dict[str, Any]) -> str | None:
    hashes = entry.get("hashes") or {}
    value = hashes.get("sha256")
    return str(value).lower() if value else None


def _plain(value: Any) -> Any:
    """Convert tomlkit containers to plain Python values."""
    if hasattr(value, "unwrap"):
        return value.unwrap()
    return value


def _guess_index(files: list[LockedFile]) -> str | None:
    for f in files:
        if f.url and urlsplit(f.url).hostname in _PYPI_FILE_HOSTS:
            return PYPI_SIMPLE
    return None


class Lockfile:
    """A parsed pylock.toml document."""

    def __init__(self, text: str, path: Path | None = None) -> None:
        self.path = path
        try:
            self.doc = tomlkit.parse(text)
        except Exception as exc:  # tomlkit raises several parse error types
            raise LockError(f"{path or 'lockfile'}: not valid TOML: {exc}") from exc
        if "lock-version" not in self.doc:
            raise LockError(f"{path or 'lockfile'}: missing lock-version; not a pylock.toml file")
        version = str(self.doc["lock-version"])
        if not version.startswith("1."):
            raise LockError(f"{path or 'lockfile'}: unsupported lock-version {version}")
        self.packages = list(self._read_packages())

    @classmethod
    def load(cls, path: str | Path) -> Lockfile:
        p = Path(path)
        try:
            text = p.read_text(encoding="utf-8")
        except OSError as exc:
            raise LockError(f"{p}: {exc.strerror or exc}") from exc
        return cls(text, p)

    def _read_packages(self) -> Iterator[LockedPackage]:
        packages = self.doc.get("packages", [])
        if not isinstance(packages, (AoT, list)):
            raise LockError("packages must be an array of tables")
        for table in packages:
            plain = _plain(table)
            files: list[LockedFile] = []
            sdist = plain.get("sdist")
            if sdist:
                fn = _filename(sdist)
                if fn:
                    files.append(LockedFile(fn, sdist.get("url"), _sha256(sdist), "sdist"))
            for wheel in plain.get("wheels") or []:
                fn = _filename(wheel)
                if fn:
                    files.append(LockedFile(fn, wheel.get("url"), _sha256(wheel), "wheel"))
            source = "index"
            for other in ("vcs", "directory", "archive"):
                if other in plain:
                    source = other
            index = plain.get("index")
            if source == "index" and not index:
                index = _guess_index(files)
            identities = plain.get(IDENTITIES_KEY)
            tool = (plain.get("tool") or {}).get(TOOL_KEY) or {}
            yield LockedPackage(
                name=str(plain["name"]),
                version=str(plain["version"]) if plain.get("version") else None,
                index=str(index).rstrip("/") if index else None,
                files=files,
                identities=[dict(i) for i in identities] if identities is not None else None,
                unattested=set(tool.get(UNATTESTED_KEY) or []),
                source=source,
                table=table,
            )

    def by_name(self) -> dict[str, LockedPackage]:
        return {p.key: p for p in self.packages}

    def set_identities(
        self,
        package: LockedPackage,
        identities: list[dict[str, Any]] | None,
        unattested: set[str] | None = None,
    ) -> None:
        """Write (or remove) a package's identities and unattested-file list."""
        table: Table = package.table
        if identities:
            arr = tomlkit.array()
            for ident in identities:
                inline = tomlkit.inline_table()
                inline.update(ident)
                arr.append(inline)
            table[IDENTITIES_KEY] = arr
        elif IDENTITIES_KEY in table:
            del table[IDENTITIES_KEY]
        package.identities = [dict(i) for i in identities] if identities else None

        unattested = set(unattested or ())
        tool = table.get("tool")
        if unattested:
            if tool is None:
                tool = tomlkit.table()
                table["tool"] = tool
            section = tomlkit.table()
            section[UNATTESTED_KEY] = sorted(unattested)
            tool[TOOL_KEY] = section
        elif tool is not None and TOOL_KEY in tool:
            del tool[TOOL_KEY]
            if not tool:
                del table["tool"]
        package.unattested = unattested

    def dumps(self) -> str:
        return tomlkit.dumps(self.doc)
