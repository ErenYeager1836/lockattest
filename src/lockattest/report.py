"""Rendering reports as text, JSON, Markdown or GitHub annotations."""

from __future__ import annotations

import json

from .check import FAILURES, STRICT_FAILURES, Finding, Report, Status

_QUIET = {Status.OK, Status.UNCHANGED, Status.KNOWN_UNATTESTED, Status.SKIPPED}

_ICON = {
    Status.OK: "ok",
    Status.PINNED: "pinned",
    Status.UNCHANGED: "ok",
}


def _where(f: Finding) -> str:
    who = f"{f.package} {f.version}" if f.version else f.package
    return f"{who} {f.filename}" if f.filename else who


def _severity(f: Finding, strict: bool) -> str:
    if f.status in FAILURES or (strict and f.status in STRICT_FAILURES):
        return "error"
    if f.status in _QUIET or f.status in (Status.PINNED,):
        return "info"
    return "warning"


def text(report: Report, strict: bool = False, verbose: bool = False) -> str:
    lines = []
    for f in report.findings:
        if not verbose and f.status in _QUIET:
            continue
        sev = _severity(f, strict)
        mark = {"error": "FAIL", "warning": "warn", "info": "  ok"}[sev]
        lines.append(f"{mark} {f.status.value:<16} {_where(f)}: {f.detail}")
    counts = ", ".join(f"{v} {k}" for k, v in report.counts().items()) or "nothing to check"
    verdict = "FAILED" if report.failed(strict) else "passed"
    lines.append(f"lockattest {report.command} {verdict}: {counts}")
    return "\n".join(lines)


def as_json(report: Report, strict: bool = False) -> str:
    return json.dumps(
        {
            "command": report.command,
            "passed": not report.failed(strict),
            "strict": strict,
            "counts": report.counts(),
            "lockfile_changed": report.changed_file,
            "findings": [f.as_dict() for f in report.findings],
        },
        indent=2,
    )


def _md_escape(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def markdown(report: Report, strict: bool = False) -> str:
    rows = [f for f in report.findings if f.status not in _QUIET]
    verdict = "failed" if report.failed(strict) else "passed"
    out = [f"### lockattest {report.command}: {verdict}", ""]
    counts = ", ".join(f"{v} {k}" for k, v in report.counts().items())
    out.append(counts or "Nothing to check.")
    if rows:
        out += ["", "| | Package | File | Status | Detail |", "|---|---|---|---|---|"]
        icon = {"error": ":x:", "warning": ":warning:", "info": ":white_check_mark:"}
        for f in rows:
            out.append(
                f"| {icon[_severity(f, strict)]} | {_md_escape(f.package)} {f.version or ''} "
                f"| {_md_escape(f.filename or '')} | {f.status.value} | {_md_escape(f.detail)} |"
            )
    return "\n".join(out) + "\n"


def github(report: Report, lockfile: str, strict: bool = False) -> str:
    """GitHub Actions workflow commands, one annotation per notable finding."""
    lines = []
    for f in report.findings:
        sev = _severity(f, strict)
        if sev == "info":
            continue
        msg = f"{_where(f)}: {f.status.value}: {f.detail}"
        msg = msg.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        lines.append(f"::{sev} file={lockfile},title=lockattest {f.status.value}::{msg}")
    lines.append(text(report, strict).splitlines()[-1])
    return "\n".join(lines)
