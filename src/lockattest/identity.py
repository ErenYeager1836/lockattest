"""Publisher identities: normalizing, comparing and describing them.

An identity is the table PEP 751 stores in ``[[packages.attestation-identities]]``:
``kind`` plus the publisher-specific keys from the index-hosted attestation
spec (PEP 740), for example::

    {kind = "GitHub", repository = "pypa/sampleproject", workflow = "release.yml"}
"""

from __future__ import annotations

from typing import Any

from pydantic import TypeAdapter, ValidationError
from pypi_attestations import Publisher

# The keys that the Sigstore certificate actually proves, per publisher kind.
# Other keys (a GitHub environment, for example) are PyPI's claim only, so they
# are recorded but do not decide whether two identities are the same.
PROVEN_KEYS: dict[str, tuple[str, ...]] = {
    "GitHub": ("repository", "workflow"),
    "GitLab": ("repository", "workflow_filepath"),
    "Google": ("email",),
    "CircleCI": ("project_id", "pipeline_definition_id", "vcs_origin", "vcs_ref"),
}

_PUBLISHER = TypeAdapter(Publisher)


class UnsupportedIdentity(ValueError):
    """An identity whose kind this version cannot turn into a verification policy."""


def normalize(identity: dict[str, Any]) -> dict[str, Any]:
    """Drop empty values and put ``kind`` first, other keys sorted."""
    if "kind" not in identity or not identity["kind"]:
        raise UnsupportedIdentity(f"identity without kind: {identity!r}")
    out: dict[str, Any] = {"kind": str(identity["kind"])}
    for k in sorted(identity):
        v = identity[k]
        if k == "kind" or v is None or v == "":
            continue
        out[k] = v
    return out


def from_publisher(publisher: Any) -> dict[str, Any]:
    """Identity dict from a pypi_attestations publisher model."""
    return normalize(publisher.model_dump())


def key(identity: dict[str, Any]) -> tuple[Any, ...]:
    """Comparison key: kind plus the certificate-proven fields."""
    kind = identity.get("kind")
    fields = PROVEN_KEYS.get(str(kind))
    if fields is None:
        fields = tuple(sorted(k for k in identity if k != "kind"))
        return (kind, *((f, identity.get(f)) for f in fields))
    return (kind, *(identity.get(f) or None for f in fields))


def same(a: dict[str, Any], b: dict[str, Any]) -> bool:
    return key(a) == key(b)


def dedupe(identities: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: dict[tuple[Any, ...], dict[str, Any]] = {}
    for ident in identities:
        seen.setdefault(key(ident), normalize(ident))
    return sorted(seen.values(), key=lambda i: repr(key(i)))


def same_set(a: list[dict[str, Any]], b: list[dict[str, Any]]) -> bool:
    return {key(i) for i in a} == {key(i) for i in b}


def to_publisher(identity: dict[str, Any]) -> Any:
    """Turn a recorded identity into a publisher that can verify attestations."""
    try:
        return _PUBLISHER.validate_python(normalize(identity))
    except ValidationError as exc:
        raise UnsupportedIdentity(f"cannot verify identity {identity!r}: {exc}") from exc


def describe(identity: dict[str, Any]) -> str:
    kind = identity.get("kind")
    if kind == "GitHub":
        text = f"GitHub {identity.get('repository')} ({identity.get('workflow')})"
    elif kind == "GitLab":
        text = f"GitLab {identity.get('repository')} ({identity.get('workflow_filepath')})"
    elif kind == "Google":
        text = f"Google {identity.get('email')}"
    elif kind == "CircleCI":
        text = f"CircleCI project {identity.get('project_id')}"
        if identity.get("vcs_origin"):
            text += f" ({identity['vcs_origin']})"
    else:
        rest = ", ".join(f"{k}={v}" for k, v in identity.items() if k != "kind")
        text = f"{kind} {rest}".strip()
    env = identity.get("environment")
    if env:
        text += f" [env {env}]"
    return text


def describe_all(identities: list[dict[str, Any]] | None) -> str:
    if not identities:
        return "none"
    return "; ".join(describe(i) for i in identities)
