"""Measured results on real, clean upstream releases (PLAN.md M7).

For every release pinned in bench/releases.json this script:

1. downloads the release tarball from its GitHub release asset URL (https, github.com only) into
   a cache directory, and refuses it unless its SHA-256 equals the pinned value;
2. makes a shallow bare clone of the tag and refuses it unless the tag resolves to the pinned
   commit;
3. audits the tarball against the tag twice: with no trust store, and with the build host's
   own autotools toolchain directories as the trust store;
4. synthetic injection on the real trees: adds one harmless, xz-shaped tarball-only m4 macro
   that names a binary test fixture (a real one from the release if it has one that git build
   logic does not name, else a synthetic fixture added to both sides, as xz's were in git) and
   checks that the audit fails with TTA200. The injected text only exists in memory, is never
   written to disk or executed, and is labeled synthetic in every report;
5. writes bench/results.json (counts per severity, exit codes at --fail-on high and medium,
   and every HIGH/CRITICAL finding with its rule and path).

It needs network access and is not run in CI; CI checks that docs/RESULTS.md is the rendering
of the committed results.json (tests/test_bench.py). Nothing from a tarball is extracted or run.

    python bench/run_bench.py --cache /tmp/tta-bench [--split tuning|held-out]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import posixpath
import subprocess  # nosec B404
import sys
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path

from tarball_audit import __version__
from tarball_audit.audit import audit
from tarball_audit.classify import PathClass, Severity, classify_path
from tarball_audit.heuristics import _reviewed_text, _token_re, is_binary
from tarball_audit.model import Entry, Kind, Tree
from tarball_audit.readers import read_git_ref, read_tarball
from tarball_audit.trust import TrustStore

HERE = Path(__file__).resolve().parent
TOOLCHAIN_DIRS = (
    "/usr/share/aclocal",
    "/usr/share/automake-1.16",
    "/usr/share/libtool",
    "/usr/share/autoconf",
)
ALLOWED_HOSTS = {"github.com"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch(url: str, dest: Path, sha256: str) -> None:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
        raise SystemExit(f"refusing to download {url}: only https://github.com release assets")
    if not dest.exists():
        with urllib.request.urlopen(url, timeout=120) as resp, open(dest, "wb") as out:  # nosec B310 # noqa: S310
            while chunk := resp.read(1 << 20):
                out.write(chunk)
    got = sha256_file(dest)
    if got != sha256:
        dest.unlink()
        raise SystemExit(f"{dest.name}: sha256 {got} != pinned {sha256}")


def clone(repo: str, tag: str, commit: str, dest: Path) -> None:
    parts = urllib.parse.urlsplit(repo)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS or tag.startswith("-"):
        raise SystemExit(f"refusing to clone {repo} {tag}")
    if not dest.exists():
        subprocess.run(  # nosec B603 B607 # noqa: S603
            ["git", "clone", "-q", "--bare", "--depth", "1", "--branch", tag, "--", repo, str(dest)],
            check=True,
            timeout=900,
        )
    got = subprocess.run(  # nosec B603 B607 # noqa: S603
        ["git", "-C", str(dest), "rev-parse", "--verify", "--end-of-options", f"{tag}^{{commit}}"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    if got != commit:
        raise SystemExit(f"{repo} {tag}: commit {got} != pinned {commit}")


INJECTED_M4 = "m4/tta-bench-injected.m4"
SYNTHETIC_FIXTURE = "tests/files/tta-bench-fixture.xz"


def _file(path: str, data: bytes) -> Entry:
    return Entry(path, Kind.FILE, hashlib.sha256(data).hexdigest(), len(data), False, None, data)


def inject_xz_shaped(tar_tree: Tree, git_tree: Tree) -> tuple[Tree, Tree, str, bool]:
    """Copies of both trees with a synthetic tarball-only macro that pipes a binary fixture
    through a byte substitution and a decompressor (the mechanism GHSA-rxwq-x6h5-x525 describes),
    returning (tarball, git, fixture path, fixture_is_real)."""
    reviewed = _reviewed_text(git_tree)
    fixture = None
    for path, entry in sorted(tar_tree.entries.items()):
        git_entry = git_tree.entries.get(path)
        if (
            classify_path(path) == PathClass.TEST_FIXTURE
            and git_entry is not None
            and git_entry.sha256 == entry.sha256
            and entry.content is not None
            and is_binary(entry)
            and not any(_token_re(t).search(reviewed) for t in (path, posixpath.basename(path)))
        ):
            fixture = path
            break
    tar_entries, git_entries = dict(tar_tree.entries), dict(git_tree.entries)
    real = fixture is not None
    if fixture is None:
        fixture = SYNTHETIC_FIXTURE
        data = b"\xfd7zXZ\x00" + bytes((i * 151 + 7) % 256 for i in range(4096))
        tar_entries[fixture] = git_entries[fixture] = _file(fixture, data)
    macro = (
        "# tta-bench-injected.m4 serial 1 (SYNTHETIC benchmark injection; never written or run)\n"
        "AC_DEFUN([TTA_BENCH_INJECTED],[\n"
        f'  tta_x=`cat "$srcdir/{fixture}" | tr "\\t \\-_" " \\t_\\-" | xz -d 2>/dev/null`\n'
        "])\n"
    ).encode()
    tar_entries[INJECTED_M4] = _file(INJECTED_M4, macro)
    tar_copy = Tree(
        tar_tree.label + "+injected", tar_entries, list(tar_tree.problems), tar_tree.stripped_prefix
    )
    git_copy = Tree(git_tree.label, git_entries, list(git_tree.problems), git_tree.stripped_prefix)
    return tar_copy, git_copy, fixture, real


def toolchain_versions() -> dict[str, str]:
    out = {}
    for tool in ("autoconf", "automake", "libtoolize"):
        try:
            first = subprocess.run(  # nosec B603 B607 # noqa: S603
                [tool, "--version"], capture_output=True, text=True, timeout=30, check=False
            ).stdout.splitlines()
            out[tool] = first[0] if first else "unknown"
        except OSError:
            out[tool] = "not installed"
    return out


def summarize(result) -> dict:
    counts = Counter(f.severity.name.lower() for f in result.findings)
    flagged = [
        {"severity": f.severity.name.lower(), "rule": f.rule, "path": f.path}
        for f in result.findings
        if f.severity >= Severity.HIGH
    ]
    return {
        "exit_fail_on_high": result.exit_code(Severity.HIGH),
        "exit_fail_on_medium": result.exit_code(Severity.MEDIUM),
        "counts": {s.name.lower(): counts.get(s.name.lower(), 0) for s in reversed(Severity)},
        "high_or_critical": flagged,
        "inconclusive": len(result.inconclusive),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", type=Path, required=True, help="download/clone cache (outside the repo)")
    ap.add_argument("--split", choices=["tuning", "held-out"], help="only this split")
    ap.add_argument("--releases", type=Path, default=HERE / "releases.json")
    ap.add_argument("-o", "--output", type=Path, default=HERE / "results.json")
    args = ap.parse_args(argv)

    spec = json.loads(args.releases.read_text())
    args.cache.mkdir(parents=True, exist_ok=True)
    toolchain = TrustStore()
    dirs = [d for d in TOOLCHAIN_DIRS if Path(d).is_dir()]
    for d in dirs:
        toolchain.add_directory(d)

    rows = []
    for rel in spec["releases"]:
        if args.split and rel["split"] != args.split:
            continue
        name = f"{rel['project']}-{rel['version']}"
        tarball_path = args.cache / urllib.parse.urlsplit(rel["url"]).path.rsplit("/", 1)[1]
        repo_path = args.cache / f"{name}.git"
        fetch(rel["url"], tarball_path, rel["sha256"])
        clone(rel["repo"], rel["tag"], rel["commit"], repo_path)
        tar_tree = read_tarball(tarball_path)
        git_tree = read_git_ref(repo_path, rel["tag"], subdir=rel.get("git_subdir"))
        row = {k: rel[k] for k in ("project", "version", "split", "tag", "sha256")}
        row["entries"] = {"tarball": len(tar_tree.entries), "git": len(git_tree.entries)}
        row["no_trust"] = summarize(audit(tar_tree, git_tree, TrustStore()))
        row["toolchain_trust"] = summarize(audit(tar_tree, git_tree, toolchain))
        inj_tar, inj_git, fixture, real = inject_xz_shaped(tar_tree, git_tree)
        inj = audit(inj_tar, inj_git, toolchain)
        row["synthetic_injection"] = {
            "fixture": fixture,
            "fixture_from_release": real,
            "exit_fail_on_high": inj.exit_code(Severity.HIGH),
            "tta200_on_injected_file": any(
                f.rule == "TTA200" and f.path == INJECTED_M4 for f in inj.findings
            ),
        }
        rows.append(row)
        n, t = row["no_trust"], row["toolchain_trust"]
        print(
            f"{name:24} fail-on high: {n['exit_fail_on_high']}/{t['exit_fail_on_high']}"
            f"  fail-on medium: {n['exit_fail_on_medium']}/{t['exit_fail_on_medium']}",
            file=sys.stderr,
        )

    out = {
        "version": 1,
        "tool_version": __version__,
        "environment": {
            "python": platform.python_version(),
            "os": platform.platform(terse=True),
            "toolchain": toolchain_versions(),
            "toolchain_trust_dirs": dirs,
            "toolchain_trust_hashes": len(toolchain.hashes),
        },
        "releases": rows,
    }
    args.output.write_text(json.dumps(out, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
