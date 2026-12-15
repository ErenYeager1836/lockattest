"""Command-line interface: ``lockattest pin|verify|diff``."""

from __future__ import annotations

import argparse
import logging
import os
import subprocess
import sys
from pathlib import Path

from . import __version__, check, report
from .index import Fetcher, Index
from .lock import LockError, Lockfile

EXIT_OK, EXIT_FAIL, EXIT_USAGE = 0, 1, 2


def _load_ref(
    spec: str, default_path: Path | None = None, missing_ok: bool = False
) -> Lockfile | None:
    """Load a lockfile from a path, ``git:REF`` (same path) or ``git:REF:PATH``.

    With ``missing_ok``, a ref that exists but lacks the file gives ``None``
    (the lockfile is new in this change).
    """
    if spec == "none":
        return None
    if not spec.startswith("git:"):
        return Lockfile.load(spec)
    ref, _, rel = spec[4:].partition(":")
    ref = ref or "HEAD"
    if rel:  # git:REF:PATH, PATH relative to the repository root
        cwd, obj = Path.cwd(), f"{ref}:{rel}"
    elif default_path is not None:  # same file as default_path, at REF
        cwd, obj = default_path.resolve().parent, f"{ref}:./{default_path.name}"
    else:
        raise LockError(f"{spec}: no path given")
    try:
        blob = subprocess.run(
            ["git", "show", obj], cwd=cwd, capture_output=True, text=True, check=True
        ).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        detail = getattr(exc, "stderr", "") or str(exc)
        if missing_ok and ("does not exist in" in detail or "exists on disk, but not in" in detail):
            return None
        raise LockError(f"{spec}: {detail.strip()}") from exc
    return Lockfile(blob, Path(obj))


def _auto_baseline(path: Path) -> Lockfile | None:
    """The committed version of the lockfile, if there is one."""
    try:
        return _load_ref("git:HEAD", path)
    except LockError:
        return None


def _emit(rep: check.Report, args: argparse.Namespace, lockfile: str) -> None:
    fmt = args.format
    strict = getattr(args, "strict", False)
    if fmt == "json":
        out = report.as_json(rep, strict)
    elif fmt == "markdown":
        out = report.markdown(rep, strict)
    elif fmt == "github":
        out = report.github(rep, lockfile, strict)
    else:
        out = report.text(rep, strict, args.verbose)
    print(out)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if fmt == "github" and summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(report.markdown(rep, strict))


def _common(p: argparse.ArgumentParser, network: bool = True) -> None:
    p.add_argument(
        "--format",
        choices=["text", "json", "markdown", "github"],
        default="text",
        help="output format (github: workflow annotations plus a step summary)",
    )
    p.add_argument("-v", "--verbose", action="store_true", help="also list passing entries")
    if network:
        p.add_argument(
            "--offline",
            action="store_true",
            default=os.environ.get("LOCKATTEST_OFFLINE") == "1",
            help="use Sigstore's bundled trust root instead of refreshing it over TUF",
        )
        p.add_argument("-j", "--jobs", type=int, default=8, help="parallel requests (default 8)")
        p.add_argument(
            "--ignore",
            action="append",
            default=[],
            metavar="PACKAGE",
            help="skip a package (repeatable)",
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lockattest",
        description="Pin and verify PEP 740 publisher identities in pylock.toml lockfiles.",
    )
    parser.add_argument("--version", action="version", version=f"lockattest {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser(
        "pin",
        help="record verified publisher identities in the lockfile",
        description="Fetch each locked file's attestations, verify them with Sigstore, and "
        "write the publisher identities to [[packages.attestation-identities]]. Identities "
        "already pinned, here or in the baseline, win over what the index says now.",
    )
    p.add_argument("lockfile", nargs="?", default="pylock.toml")
    p.add_argument(
        "--baseline",
        default="auto",
        help="earlier lockfile whose pins must be kept: a path, git:REF, git:REF:PATH, "
        "or none (default auto: the committed file at git HEAD, if any)",
    )
    p.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="PACKAGE",
        help="accept a changed publisher for this package (repeatable)",
    )
    p.add_argument(
        "--check",
        action="store_true",
        help="do not write; exit 1 if the lockfile is missing pins or would change",
    )
    p.add_argument("-o", "--output", help="write to this file instead of in place")
    _common(p)

    v = sub.add_parser(
        "verify",
        help="check every locked file against the pinned identities",
        description="For each locked file, fetch its attestations and require one that "
        "verifies, for the file's sha256, under a pinned identity. No files are downloaded.",
    )
    v.add_argument("lockfile", nargs="?", default="pylock.toml")
    v.add_argument(
        "--strict",
        action="store_true",
        help="also fail on packages without a pinned identity",
    )
    _common(v)

    d = sub.add_parser(
        "diff",
        help="compare pinned identities between two lockfiles (offline)",
        description="Report packages whose publisher changed or whose pin was dropped. "
        "Use in pull requests: lockattest diff git:origin/main pylock.toml",
    )
    d.add_argument("base", help="old lockfile: a path, git:REF or git:REF:PATH")
    d.add_argument("head", nargs="?", default="pylock.toml", help="new lockfile")
    d.add_argument(
        "--strict", action="store_true", help="also fail on packages without a pinned identity"
    )
    _common(d, network=False)
    return parser


def main(argv: list[str] | None = None, fetcher: Fetcher | None = None) -> int:
    args = build_parser().parse_args(argv)
    # Verifications run against a trust root refreshed once up front, and
    # sigstore warns on each of them that it is not refreshing it again.
    logging.getLogger("sigstore").setLevel(logging.ERROR)
    try:
        if args.command == "diff":
            head = Lockfile.load(args.head)
            base = _load_ref(args.base, Path(args.head), missing_ok=True)
            rep = check.diff(base, head)
            _emit(rep, args, args.head)
            return EXIT_FAIL if rep.failed(args.strict) else EXIT_OK

        lock = Lockfile.load(args.lockfile)
        index = Index(fetcher)
        if args.command == "verify":
            rep = check.verify(
                lock, index, offline=args.offline, jobs=args.jobs, ignore=args.ignore
            )
            _emit(rep, args, args.lockfile)
            return EXIT_FAIL if rep.failed(args.strict) else EXIT_OK

        path = Path(args.lockfile)
        if args.baseline == "auto":
            baseline = _auto_baseline(path)
        else:
            baseline = _load_ref(args.baseline, path)
        rep = check.pin(
            lock,
            index,
            baseline=baseline,
            accept=args.accept,
            offline=args.offline,
            jobs=args.jobs,
            ignore=args.ignore,
        )
        _emit(rep, args, args.lockfile)
        if args.check:
            return EXIT_FAIL if rep.failed() or rep.changed_file else EXIT_OK
        if rep.changed_file:
            Path(args.output or path).write_text(lock.dumps(), encoding="utf-8")
        elif args.output:
            Path(args.output).write_text(lock.dumps(), encoding="utf-8")
        return EXIT_FAIL if rep.failed() else EXIT_OK
    except (LockError, check.TrustRootError) as exc:
        print(f"lockattest: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
