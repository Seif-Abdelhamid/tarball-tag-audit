"""Offline check for installed XZ Utils 5.6.0 / 5.6.1 (CVE-2024-3094) from package databases.

Reads the package manager's own database files, never runs a package manager and never loads
the library:

- dpkg:   ``var/lib/dpkg/status`` (Debian, Ubuntu)
- apk:    ``lib/apk/db/installed`` (Alpine)
- pacman: ``var/lib/pacman/local/*/desc`` (Arch)

The affected *upstream* versions are 5.6.0 and 5.6.1 (CVE record, CNA Red Hat). Distribution
versions add epochs and revisions (``1:5.6.1-1``, ``5.6.1-r0``), which are stripped before
comparing. A version whose string starts with an affected number but carries a ``really``
marker (packaging that keeps a higher version number while shipping older code) is reported as
REVIEW, not as clean or affected: only the distribution's own advisory can settle it.

Verdicts are fail-closed: a database that cannot be read, or no database at all, is
inconclusive (exit 2), never "not affected".
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, replace
from enum import StrEnum
from pathlib import Path

AFFECTED_UPSTREAM = ("5.6.0", "5.6.1")
MAX_DB_BYTES = 64 * 1024 * 1024
_MAX_PACMAN_ENTRIES = 100_000

# Binary/library package names built from the xz source package on each family.
_DPKG_NAMES = frozenset({"xz-utils", "liblzma5", "liblzma-dev", "xzdec", "lzma"})
_APK_NAMES = frozenset({"xz", "xz-libs", "xz-dev"})
_PACMAN_NAMES = frozenset({"xz", "lib32-xz"})
# dpkg states whose package files are not on disk; anything else (installed, unpacked,
# half-configured, triggers-pending, ...) counts as present, so a broken install is not missed.
_DPKG_ABSENT = frozenset({"not-installed", "config-files"})
_AFFECTED_RE = re.compile(r"^(5\.6\.[01])(?![0-9])")


class Verdict(StrEnum):
    AFFECTED = "affected"
    REVIEW = "review"
    NOT_AFFECTED = "not_affected"


@dataclass(frozen=True)
class Package:
    manager: str
    name: str
    version: str
    source: str  # source/origin/base package as recorded in the database
    upstream: str
    verdict: Verdict
    reason: str


class DatabaseError(Exception):
    pass


def _read(path: Path) -> str:
    try:
        size = path.stat().st_size
        if size > MAX_DB_BYTES:
            raise DatabaseError(f"{path}: {size} bytes exceeds the {MAX_DB_BYTES}-byte limit")
        return path.read_bytes().decode("utf-8", errors="replace")
    except OSError as exc:
        raise DatabaseError(f"{path}: {exc.strerror or exc}") from exc


def upstream_version(manager: str, version: str) -> str:
    """Strip epoch and distribution revision: dpkg ``[epoch:]upstream[-rev]``, apk
    ``upstream-rN``, pacman ``[epoch:]pkgver-pkgrel``."""
    v = version.strip()
    if ":" in v:
        v = v.split(":", 1)[1]
    if manager == "apk":
        v = re.sub(r"-r\d+$", "", v)
    elif "-" in v:
        v = v.rsplit("-", 1)[0]
    return v


_REALLY_RE = re.compile(r"[+~.]really([0-9][0-9A-Za-z.~+]*)", re.I)


def judge(upstream: str, trust_really: bool = False) -> tuple[Verdict, str]:
    """Verdict for one upstream version string. ``trust_really`` accepts a ``+really<version>``
    marker as the version actually shipped (Debian's revert was 5.6.1+really5.4.5-1); it is off
    by default because the marker is a packaging convention, not a guarantee."""
    m = _AFFECTED_RE.match(upstream)
    if not m:
        return Verdict.NOT_AFFECTED, f"upstream version {upstream} is not 5.6.0 or 5.6.1"
    really = _REALLY_RE.search(upstream)
    if really:
        shipped = really.group(1)
        if trust_really and not _AFFECTED_RE.match(shipped):
            return (
                Verdict.NOT_AFFECTED,
                f"version marker says {shipped} is shipped under the {m.group(1)} number (trusted by option)",
            )
        return (
            Verdict.REVIEW,
            f"version starts with affected {m.group(1)} but says it really ships {shipped}; "
            "confirm with the distribution's changelog or advisory",
        )
    return Verdict.AFFECTED, f"upstream version {m.group(1)} is affected by CVE-2024-3094"


def _pkg(manager: str, name: str, version: str, source: str) -> Package:
    up = upstream_version(manager, version)
    verdict, reason = judge(up)
    return Package(manager, name, version, source, up, verdict, reason)


def _stanzas(text: str) -> list[dict[str, str]]:
    """RFC-822-style stanzas separated by blank lines; continuation lines are ignored."""
    out: list[dict[str, str]] = []
    cur: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            if cur:
                out.append(cur)
            cur = {}
            continue
        if line[:1] in (" ", "\t") or ":" not in line:
            continue
        key, _, val = line.partition(":")
        cur.setdefault(key.strip(), val.strip())
    if cur:
        out.append(cur)
    return out


def parse_dpkg_status(text: str) -> list[Package]:
    pkgs = []
    for st in _stanzas(text):
        name = st.get("Package", "")
        status = st.get("Status", "").split()
        if not name or "Version" not in st or not status or status[-1] in _DPKG_ABSENT:
            continue  # removed packages keep stanzas with e.g. "deinstall ok config-files"
        source = st.get("Source", name).split(" ", 1)[0]
        if source == "xz-utils" or name in _DPKG_NAMES:
            pkgs.append(_pkg("dpkg", name, st["Version"], source))
    return pkgs


def parse_apk_installed(text: str) -> list[Package]:
    pkgs = []
    for st in _apk_records(text):
        name, version = st.get("P", ""), st.get("V", "")
        origin = st.get("o", name)
        if name and version and (origin == "xz" or name in _APK_NAMES):
            pkgs.append(_pkg("apk", name, version, origin))
    return pkgs


def _apk_records(text: str) -> list[dict[str, str]]:
    """apk's installed db: one ``X:value`` per line, records separated by blank lines. Keys are
    single characters and repeat (F:/R: file lines), so only the first occurrence is kept."""
    out: list[dict[str, str]] = []
    cur: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            if cur:
                out.append(cur)
            cur = {}
            continue
        if len(line) >= 2 and line[1] == ":":
            cur.setdefault(line[0], line[2:].strip())
    if cur:
        out.append(cur)
    return out


def parse_pacman_desc(text: str) -> Package | None:
    fields: dict[str, str] = {}
    key = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("%") and line.endswith("%") and len(line) > 2:
            key = line[1:-1]
            continue
        if key and line and key not in fields:
            fields[key] = line
    name, version = fields.get("NAME", ""), fields.get("VERSION", "")
    base = fields.get("BASE", name)
    if name and version and (base == "xz" or name in _PACMAN_NAMES):
        return _pkg("pacman", name, version, base)
    return None


def parse_pacman_local(directory: Path) -> list[Package]:
    pkgs = []
    try:
        entries = sorted(directory.iterdir())
    except OSError as exc:
        raise DatabaseError(f"{directory}: {exc.strerror or exc}") from exc
    if len(entries) > _MAX_PACMAN_ENTRIES:
        raise DatabaseError(f"{directory}: more than {_MAX_PACMAN_ENTRIES} entries")
    for entry in entries:
        desc = entry / "desc"
        if entry.is_dir() and not entry.is_symlink() and desc.is_file():
            p = parse_pacman_desc(_read(desc))
            if p:
                pkgs.append(p)
    return pkgs


@dataclass
class InstalledResult:
    databases: list[str]
    packages: list[Package]
    errors: list[str]

    def exit_code(self) -> int:
        if any(p.verdict == Verdict.AFFECTED for p in self.packages):
            return 1
        if self.errors or not self.databases or any(p.verdict == Verdict.REVIEW for p in self.packages):
            return 2
        return 0

    def verdict(self) -> str:
        return {0: "NOT AFFECTED", 1: "AFFECTED", 2: "INCONCLUSIVE"}[self.exit_code()]


def check(
    root: Path | None = None,
    dpkg_status: Path | None = None,
    apk_installed: Path | None = None,
    pacman_local: Path | None = None,
    trust_really: bool = False,
) -> InstalledResult:
    """Check explicit database paths, or auto-detect the databases under ``root``."""
    given = (("dpkg", dpkg_status), ("apk", apk_installed), ("pacman", pacman_local))
    explicit = [(m, p) for m, p in given if p]
    if not explicit and root is not None:
        candidates = [
            ("dpkg", root / "var/lib/dpkg/status"),
            ("apk", root / "lib/apk/db/installed"),
            ("pacman", root / "var/lib/pacman/local"),
        ]
        explicit = [(m, p) for m, p in candidates if p.exists()]
    result = InstalledResult([], [], [])
    for manager, path in explicit:
        try:
            if manager == "dpkg":
                found = parse_dpkg_status(_read(path))
            elif manager == "apk":
                found = parse_apk_installed(_read(path))
            else:
                found = parse_pacman_local(path)
        except DatabaseError as exc:
            result.errors.append(str(exc))
            continue
        result.databases.append(f"{manager}:{path}")
        for p in found:
            if trust_really:
                verdict, reason = judge(p.upstream, trust_really=True)
                p = replace(p, verdict=verdict, reason=reason)
            result.packages.append(p)
    return result


def _clean(text: str) -> str:
    return "".join(ch if ch.isprintable() else "?" for ch in text)[:200]


def render_text(result: InstalledResult) -> str:
    lines = [f"CVE-2024-3094 installed-version check: {result.verdict()}"]
    lines += [f"database: {_clean(d)}" for d in result.databases] or ["database: none found"]
    lines += [f"error: {_clean(e)}" for e in result.errors]
    if not result.packages and result.databases:
        lines.append("no xz/liblzma packages recorded as installed")
    for p in result.packages:
        lines.append(
            f"[{p.verdict.value.upper():12}] {p.manager} {_clean(p.name)} {_clean(p.version)} "
            f"(source {_clean(p.source)}): {_clean(p.reason)}"
        )
    return "\n".join(lines) + "\n"


def render_json(result: InstalledResult) -> str:
    doc = {
        "cve": "CVE-2024-3094",
        "affected_upstream_versions": list(AFFECTED_UPSTREAM),
        "verdict": result.verdict(),
        "exit_code": result.exit_code(),
        "databases": result.databases,
        "errors": result.errors,
        "packages": [{**asdict(p), "verdict": p.verdict.value} for p in result.packages],
    }
    return json.dumps(doc, indent=2, ensure_ascii=True) + "\n"
