"""Command line interface.

Exit codes (stable, for CI):
  0  pass: no finding at or above --fail-on
  1  fail: at least one finding at or above --fail-on
  2  inconclusive: the inputs could not be read completely, or a usage/input error

``installed``: 0 not affected, 1 an affected XZ Utils version is installed, 2 inconclusive (no
database found, a database could not be read, or a version needs manual review).
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

from . import __version__
from .audit import audit
from .classify import Severity
from .installed import check as check_installed
from .installed import render_json as render_installed_json
from .installed import render_text as render_installed_text
from .model import Limits
from .readers import ReaderError, read_directory, read_git_ref, read_tarball
from .reports import ReportContext, render_json, render_markdown, render_sarif, render_text
from .trust import TrustStore

EXIT_INCONCLUSIVE = 2
_SEVERITIES = [s.name.lower() for s in Severity]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _add_trust_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--trust-dir", action="append", default=[], metavar="DIR", help="trusted toolchain dir")
    p.add_argument(
        "--trust-tarball", action="append", default=[], metavar="TARBALL", help="verified upstream release"
    )
    p.add_argument("--trust-file", action="append", default=[], metavar="JSON", help="saved trust store")


def _build_trust(args) -> tuple[TrustStore, list[str]]:
    trust = TrustStore()
    sources: list[str] = []
    for f in args.trust_file:
        loaded = TrustStore.load(f)
        trust.hashes.update({k: v for k, v in loaded.hashes.items() if k not in trust.hashes})
        sources.append(f"file:{Path(f).name} ({len(loaded.hashes)} hashes)")
    for d in args.trust_dir:
        if not Path(d).is_dir():
            raise ReaderError(f"--trust-dir is not a directory: {d}")
        n = trust.add_directory(d)
        sources.append(f"dir:{d} ({n} files)")
    for t in args.trust_tarball:
        n = trust.add_tarball(t)
        sources.append(f"tarball:{Path(t).name} sha256={_sha256_file(Path(t))} ({n} files)")
    return trust, sources


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tarball-tag-audit",
        description="Does this release tarball match the git tag it claims to come from?",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    a = sub.add_parser("audit", help="compare a release tarball with a git ref or directory")
    a.add_argument("tarball", type=Path)
    src = a.add_mutually_exclusive_group(required=True)
    src.add_argument("--git", type=Path, metavar="REPO", help="local git repository (read via plumbing)")
    src.add_argument("--dir", type=Path, metavar="DIR", help="plain source directory instead of git")
    a.add_argument("--ref", help="tag or commit to compare with (required with --git)")
    a.add_argument(
        "--git-subdir",
        metavar="DIR",
        help="compare with this subdirectory of the repository (monorepos, e.g. libexpat's expat/)",
    )
    _add_trust_args(a)
    a.add_argument("--format", choices=["text", "markdown", "json", "sarif"], default="text")
    a.add_argument("-o", "--output", type=Path, help="write the report here instead of stdout")
    a.add_argument("--fail-on", choices=_SEVERITIES, default="high")
    a.add_argument(
        "--min-severity",
        choices=_SEVERITIES,
        default="low",
        help="lowest severity shown in text/markdown (json and sarif always contain everything)",
    )
    a.add_argument("--max-member-mb", type=int, default=256, help="per-file size limit")
    a.add_argument("--max-total-mb", type=int, default=2048, help="total uncompressed size limit")

    t = sub.add_parser("trust", help="build a reusable trust store (JSON) from trusted sources")
    _add_trust_args(t)
    t.add_argument("-o", "--output", type=Path, required=True)

    i = sub.add_parser(
        "installed", help="offline check of dpkg/apk/pacman databases for XZ Utils 5.6.0/5.6.1"
    )
    i.add_argument("--root", type=Path, help="filesystem root to auto-detect databases under (e.g. /)")
    i.add_argument("--dpkg-status", type=Path, metavar="FILE", help="a dpkg status file")
    i.add_argument("--apk-installed", type=Path, metavar="FILE", help="an apk installed database")
    i.add_argument("--pacman-local", type=Path, metavar="DIR", help="a pacman local database directory")
    i.add_argument(
        "--trust-really-marker",
        action="store_true",
        help="accept a '+really<version>' marker (e.g. 5.6.1+really5.4.5) as the shipped version",
    )
    i.add_argument("--format", choices=["text", "json"], default="text")
    return parser


def _run_audit(args) -> int:
    if args.git is not None and not args.ref:
        print("error: --ref is required with --git", file=sys.stderr)
        return EXIT_INCONCLUSIVE
    limits = Limits(
        max_member_bytes=args.max_member_mb * 1024 * 1024,
        max_total_bytes=args.max_total_mb * 1024 * 1024,
    )
    trust, sources = _build_trust(args)
    tarball = read_tarball(args.tarball, limits)
    if args.git_subdir and not args.git:
        print("error: --git-subdir needs --git", file=sys.stderr)
        return EXIT_INCONCLUSIVE
    if args.git:
        other = read_git_ref(args.git, args.ref, limits, subdir=args.git_subdir)
    else:
        other = read_directory(args.dir, limits)
    result = audit(tarball, other, trust)
    fail_on = Severity.parse(args.fail_on)
    ctx = ReportContext(str(args.tarball), _sha256_file(args.tarball), fail_on, sources)
    min_sev = Severity.parse(args.min_severity)
    if args.format == "json":
        report = render_json(result, ctx)
    elif args.format == "sarif":
        report = render_sarif(result, ctx)
    elif args.format == "markdown":
        report = render_markdown(result, ctx, min_sev)
    else:
        report = render_text(result, ctx, min_sev)
    if args.output:
        args.output.write_text(report, encoding="utf-8")
    else:
        sys.stdout.write(report)
    return result.exit_code(fail_on)


def _run_trust(args) -> int:
    trust, sources = _build_trust(args)
    if not trust.hashes:
        print("error: no trusted files found; give --trust-dir/--trust-tarball/--trust-file", file=sys.stderr)
        return EXIT_INCONCLUSIVE
    trust.dump(args.output)
    for s in sources:
        print(s, file=sys.stderr)
    print(f"wrote {len(trust.hashes)} hashes to {args.output}", file=sys.stderr)
    return 0


def _run_installed(args) -> int:
    if not (args.root or args.dpkg_status or args.apk_installed or args.pacman_local):
        print("error: give --root or at least one database path", file=sys.stderr)
        return EXIT_INCONCLUSIVE
    result = check_installed(
        args.root, args.dpkg_status, args.apk_installed, args.pacman_local, args.trust_really_marker
    )
    render = render_installed_json if args.format == "json" else render_installed_text
    sys.stdout.write(render(result))
    return result.exit_code()


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    runners = {"audit": _run_audit, "trust": _run_trust, "installed": _run_installed}
    try:
        return runners[args.command](args)
    except (ReaderError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INCONCLUSIVE


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
