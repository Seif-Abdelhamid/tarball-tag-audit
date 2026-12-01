"""Classify each delta by path class and decide how much it matters.

The question is not "are the trees different?" (``make dist`` output always differs from the
tag) but "did the tarball add or change something that *runs at build time* and that nobody
reviewed in git?". Classes are checked in order; the first match wins.
"""

from __future__ import annotations

import difflib
import posixpath
import re
from dataclasses import dataclass
from enum import Enum, StrEnum

from .model import Delta, Kind, Problem, Status, Tree
from .trust import TrustStore


class PathClass(StrEnum):
    M4_MACRO = "m4_macro"
    BUILD_LOGIC = "build_logic"
    AUTOTOOLS_GENERATED = "autotools_generated"
    AUTOTOOLS_HELPER = "autotools_helper"
    TEST_FIXTURE = "test_fixture"
    SOURCE = "source"
    DOCS_L10N = "docs_l10n"
    OTHER = "other"


class Severity(int, Enum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, name: str) -> Severity:
        return cls[name.upper()]


_BUILD_LOGIC_NAMES = frozenset(
    {
        "configure.ac",
        "configure.in",
        "acinclude.m4",
        "Makefile.am",
        "GNUmakefile",
        "Makefile",
        "makefile",
        "CMakeLists.txt",
        "meson.build",
        "meson_options.txt",
        "meson.options",
        "autogen.sh",
        "bootstrap",
        "bootstrap.conf",
        "build.sh",
        "SConstruct",
        "SConscript",
        "BUILD",
        "BUILD.bazel",
        "WORKSPACE",
        "setup.py",
        "build.rs",
        "Kconfig",
    }
)
_BUILD_LOGIC_SUFFIXES = (".am", ".cmake", ".mk", ".mak")
_GENERATED_NAMES = frozenset(
    {
        "configure",
        "aclocal.m4",
        "Makefile.in",
        "config.h.in",
        "config.in",
        "stamp-h.in",
        "GNUmakefile.in",
        # written by autoconf-archive's AX_AM_MACROS_STATIC (e.g. AX_CODE_COVERAGE) at autoreconf
        # time and included from Makefile.am; still scanned by the content heuristics
        "aminclude_static.am",
    }
)
_HELPER_NAMES = frozenset(
    {
        "install-sh",
        "missing",
        "compile",
        "depcomp",
        "test-driver",
        "ar-lib",
        "ylwrap",
        "mkinstalldirs",
        "ltmain.sh",
        "config.guess",
        "config.sub",
        "config.rpath",
        "mdate-sh",
        "texinfo.tex",
        "py-compile",
        "tap-driver.sh",
        "ABOUT-NLS",
        "INSTALL",
        "COPYING",
        # gettext po/ infrastructure copied in by autopoint / gettextize
        "Makefile.in.in",
        "Rules-quot",
        "Makevars.template",
        "quot.sed",
        "boldquot.sed",
        "en@quot.header",
        "en@boldquot.header",
        "insert-header.sin",
        "remove-potcdate.sin",
    }
)
_FIXTURE_DIR = re.compile(r"(^|/)(tests?|testdata|test-data|testsuite|fixtures?|samples?|corpus)(/|$)", re.I)
_SOURCE_SUFFIXES = (
    ".c",
    ".h",
    ".cc",
    ".cpp",
    ".cxx",
    ".hpp",
    ".hh",
    ".s",
    ".S",
    ".asm",
    ".go",
    ".rs",
    ".py",
    ".java",
    ".js",
    ".ts",
    ".pl",
    ".pm",
    ".rb",
    ".sh",
    ".bash",
    ".lua",
    ".y",
    ".l",
)
_GENERATED_SOURCE_PARENTS = {".c": (".y", ".l"), ".h": (".y",), ".cc": (".yy", ".ll"), ".cpp": (".ypp",)}
_DOC_SUFFIXES = (
    ".md",
    ".txt",
    ".rst",
    ".html",
    ".htm",
    ".1",
    ".3",
    ".5",
    ".7",
    ".8",
    ".info",
    ".texi",
    ".texinfo",
    ".po",
    ".pot",
    ".gmo",
    ".mo",
    ".pdf",
    ".css",
    ".svg",
    ".png",
    ".jpg",
    ".xml",
)
_DOC_NAMES = frozenset(
    {
        "ChangeLog",
        "NEWS",
        "README",
        "AUTHORS",
        "THANKS",
        "TODO",
        "COPYING.LGPL",
        "COPYING.GPL",
        "LICENSE",
        "PACKAGERS",
        "LINGUAS",
        "POTFILES.in",
        "Makevars",
        "Rules-quot",
    }
)
_DOC_DIRS = re.compile(r"(^|/)(doc|docs|man|po|po4a|translations?|lang)(/|$)")


def classify_path(path: str) -> PathClass:
    name = posixpath.basename(path)
    if name.endswith(".m4") and name != "acinclude.m4" and name != "aclocal.m4":
        return PathClass.M4_MACRO
    if name in _GENERATED_NAMES or (name.endswith(".in") and name[:-3] in ("Makefile", "config.h")):
        return PathClass.AUTOTOOLS_GENERATED
    if name in _HELPER_NAMES:
        return PathClass.AUTOTOOLS_HELPER
    if name in _BUILD_LOGIC_NAMES or name.endswith(_BUILD_LOGIC_SUFFIXES):
        return PathClass.BUILD_LOGIC
    if _FIXTURE_DIR.search(posixpath.dirname(path) + "/") and not name.endswith(_SOURCE_SUFFIXES):
        return PathClass.TEST_FIXTURE
    if name.endswith(_SOURCE_SUFFIXES):
        return PathClass.SOURCE
    if name in _DOC_NAMES or name.endswith(_DOC_SUFFIXES) or _DOC_DIRS.search(path):
        return PathClass.DOCS_L10N
    return PathClass.OTHER


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: Severity
    path: str
    status: str
    path_class: str
    message: str
    evidence: tuple[str, ...] = ()

    def as_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity.name.lower(),
            "path": self.path,
            "status": self.status,
            "path_class": self.path_class,
            "message": self.message,
            "evidence": list(self.evidence),
        }


# (class, status) -> (rule id, severity, message). Severities are the *default* before trust
# downgrades (M3) and content heuristics (M4).
_RULES: dict[tuple[PathClass, Status], tuple[str, Severity, str]] = {
    (PathClass.BUILD_LOGIC, Status.ONLY_IN_TARBALL): (
        "TTA101",
        Severity.HIGH,
        "build logic exists only in the tarball; it was never reviewed in git",
    ),
    (PathClass.BUILD_LOGIC, Status.DIFFERS): (
        "TTA102",
        Severity.HIGH,
        "build logic in the tarball differs from the tagged version",
    ),
    (PathClass.M4_MACRO, Status.ONLY_IN_TARBALL): (
        "TTA103",
        Severity.MEDIUM,
        "m4 macro exists only in the tarball (CVE-2024-3094 shipped its trigger in such a file); "
        "not byte-identical to any trusted toolchain copy",
    ),
    (PathClass.M4_MACRO, Status.DIFFERS): (
        "TTA104",
        Severity.HIGH,
        "m4 macro in the tarball differs from the tagged version",
    ),
    (PathClass.SOURCE, Status.ONLY_IN_TARBALL): (
        "TTA105",
        Severity.HIGH,
        "source file exists only in the tarball",
    ),
    (PathClass.SOURCE, Status.DIFFERS): (
        "TTA106",
        Severity.HIGH,
        "source file in the tarball differs from the tagged version",
    ),
    (PathClass.TEST_FIXTURE, Status.ONLY_IN_TARBALL): (
        "TTA107",
        Severity.MEDIUM,
        "test fixture exists only in the tarball",
    ),
    (PathClass.TEST_FIXTURE, Status.DIFFERS): (
        "TTA108",
        Severity.HIGH,
        "test fixture in the tarball differs from the tagged version",
    ),
    (PathClass.AUTOTOOLS_GENERATED, Status.ONLY_IN_TARBALL): (
        "TTA109",
        Severity.LOW,
        "generated autotools file (expected in a dist tarball; verify by regenerating with autoreconf)",
    ),
    (PathClass.AUTOTOOLS_GENERATED, Status.DIFFERS): (
        "TTA110",
        Severity.MEDIUM,
        "generated autotools file is committed in git but differs in the tarball",
    ),
    (PathClass.AUTOTOOLS_HELPER, Status.ONLY_IN_TARBALL): (
        "TTA111",
        Severity.LOW,
        "autotools helper script exists only in the tarball and is not a trusted copy",
    ),
    (PathClass.AUTOTOOLS_HELPER, Status.DIFFERS): (
        "TTA112",
        Severity.MEDIUM,
        "autotools helper script differs from the tagged version",
    ),
    (PathClass.DOCS_L10N, Status.ONLY_IN_TARBALL): (
        "TTA113",
        Severity.INFO,
        "documentation or translation file exists only in the tarball",
    ),
    (PathClass.DOCS_L10N, Status.DIFFERS): (
        "TTA114",
        Severity.LOW,
        "documentation or translation file differs from the tagged version",
    ),
    (PathClass.OTHER, Status.ONLY_IN_TARBALL): ("TTA115", Severity.MEDIUM, "file exists only in the tarball"),
    (PathClass.OTHER, Status.DIFFERS): (
        "TTA116",
        Severity.MEDIUM,
        "file in the tarball differs from the tagged version",
    ),
}

# Archive-structure problems that are suspicious in themselves (a normal ``make dist`` never
# produces them). Size limits and corruption are not findings: they make the run inconclusive.
_PROBLEM_RULES = {
    "unsafe_path": ("TTA130", Severity.HIGH),
    "link_escapes_root": ("TTA131", Severity.HIGH),
    "duplicate_member": ("TTA132", Severity.HIGH),
    "special_file": ("TTA133", Severity.HIGH),
}


_SERIAL = re.compile(rb"^#\s*(?:[\w.~+-]+\s+)?serial\s+\d+[^\n]{0,80}", re.M)
_TIMESTAMP = re.compile(rb"^(?:scriptversion|timestamp)=[^\n]{1,40}", re.M)


def declared_origin(content: bytes | None) -> str | None:
    """The version line a macro or helper declares about itself (e.g. "gettext.m4 serial 78
    (gettext-0.22.4)"). It is a *claim*, useful to find the right reference copy, never proof."""
    if not content:
        return None
    head = content[:4096]
    m = _SERIAL.search(head) or _TIMESTAMP.search(head)
    if not m:
        return None
    text = m.group(0).decode("utf-8", errors="replace").lstrip("# ").strip()
    return "".join(ch if ch.isprintable() else "?" for ch in text)


def _generated_from_git_source(path: str, git: Tree) -> str | None:
    stem, ext = posixpath.splitext(path)
    for parent_ext in _GENERATED_SOURCE_PARENTS.get(ext, ()):
        if stem + parent_ext in git.entries:
            return stem + parent_ext
    return None


_DEFINE = re.compile(r"^\s*#\s*define\s+([A-Za-z_]\w*)\s+(\S.*?)\s*$")
_LITERAL = re.compile(r'^(?:"[^"\\\n]{0,200}"|0[xX][0-9a-fA-F]{1,16}[uUlL]{0,3}|\d{1,20}[uUlL]{0,3})$')
_MAX_STAMP_FILE = 1024 * 1024


def _text(content: bytes | None) -> str | None:
    if content is None or len(content) > _MAX_STAMP_FILE:
        return None
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError:
        return None


def release_stamp_changes(old: bytes | None, new: bytes | None) -> list[str] | None:
    """If the only edits between the tagged and the released file are ``#define NAME value``
    lines whose new value is a string or number literal (release scripts stamping a version or a
    date, as in curl's curlver.h and libssh2's libssh2.h), return those defines; else None.

    Edits are compared in order (difflib opcodes), so moved code is not "only defines". The
    same macro names must be removed and added, and an added value may not be an identifier
    or an expression, because ``#define X system`` would change what code calls."""
    a, b = _text(old), _text(new)
    if a is None or b is None:
        return None
    al, bl = a.splitlines(), b.splitlines()
    changed: list[str] = []
    removed_names: set[str] = set()
    added_names: set[str] = set()
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, al, bl, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        for line in al[i1:i2]:
            m = _DEFINE.match(line)
            if not m:
                return None
            removed_names.add(m.group(1))
        for line in bl[j1:j2]:
            m = _DEFINE.match(line)
            if not m or not _LITERAL.match(m.group(2)):
                return None
            added_names.add(m.group(1))
            changed.append(f"{m.group(1)}={m.group(2)}")
    if not changed or removed_names != added_names:
        return None
    return changed


_PLACEHOLDER = re.compile(r"@[A-Za-z_][A-Za-z0-9_]*@")
# A configure substitution is one line of plain text: no statement or block characters, no
# shell expansion. Anything else is not "just the template filled in".
_SUBST_VALUE = r"[^\n;{}`$\\]{0,200}"


def matches_template(template: bytes | None, content: bytes | None) -> bool:
    """True if ``content`` is ``template`` with each ``@VAR@`` replaced by a short single-line
    value (what ``configure``/``AC_CONFIG_FILES`` does to e.g. nghttp2ver.h.in)."""
    t, c = _text(template), _text(content)
    if t is None or c is None:
        return False
    parts = _PLACEHOLDER.split(t)
    if len(parts) == 1:
        return False
    pattern = _SUBST_VALUE.join(re.escape(p) for p in parts)
    return re.fullmatch(pattern, c) is not None


def _template_in_git(path: str, git: Tree) -> str | None:
    tmpl = path + ".in"
    return tmpl if tmpl in git.entries else None


def evaluate(deltas: list[Delta], git: Tree, trust: TrustStore | None = None) -> list[Finding]:
    trust = trust or TrustStore()
    findings: list[Finding] = []
    git_by_hash: dict[str, str] = {}
    for p, e in sorted(git.entries.items()):
        if e.sha256 and e.size > 0:
            git_by_hash.setdefault(e.sha256, p)
    for d in deltas:
        if d.status == Status.IDENTICAL:
            continue
        cls = classify_path(d.path)
        if d.status == Status.ONLY_IN_GIT:
            if d.expected_by_gitattributes is None and cls in (PathClass.BUILD_LOGIC, PathClass.SOURCE):
                findings.append(
                    Finding(
                        "TTA120",
                        Severity.LOW,
                        d.path,
                        d.status.value,
                        cls.value,
                        "tagged file is missing from the tarball",
                    )
                )
            continue
        if d.status == Status.TYPE_CHANGED:
            msg = f"type changed: git {d.git.kind.value} -> tarball {d.tarball.kind.value}"
            findings.append(Finding("TTA121", Severity.HIGH, d.path, d.status.value, cls.value, msg))
            continue
        if d.status == Status.MODE_CHANGED:
            sev = Severity.MEDIUM if d.tarball.executable else Severity.INFO
            findings.append(
                Finding(
                    "TTA122",
                    sev,
                    d.path,
                    d.status.value,
                    cls.value,
                    "executable bit " + ("added" if d.tarball.executable else "removed") + " in the tarball",
                )
            )
            continue
        if d.tarball is not None and d.tarball.kind == Kind.SYMLINK:
            findings.append(
                Finding(
                    "TTA123",
                    Severity.MEDIUM,
                    d.path,
                    d.status.value,
                    cls.value,
                    f"symlink only in or changed in the tarball -> {d.tarball.link_target}",
                )
            )
            continue
        if d.expected_by_gitattributes == "export-subst":
            findings.append(
                Finding(
                    "TTA124",
                    Severity.INFO,
                    d.path,
                    d.status.value,
                    cls.value,
                    "differs, but the path has export-subst in .gitattributes",
                )
            )
            continue
        if d.expected_by_gitattributes and d.expected_by_gitattributes.startswith("submodule:"):
            findings.append(
                Finding(
                    "TTA125",
                    Severity.MEDIUM,
                    d.path,
                    d.status.value,
                    cls.value,
                    f"inside {d.expected_by_gitattributes}; contents not verifiable against this repository",
                )
            )
            continue
        rule, sev, msg = _RULES[(cls, d.status)]
        evidence: list[str] = []
        origin = trust.origin(d.tarball.sha256 if d.tarball else None)
        if cls in (PathClass.M4_MACRO, PathClass.AUTOTOOLS_HELPER) and d.tarball is not None:
            claim = declared_origin(d.tarball.content)
            if claim:
                evidence.append(f"declares:{claim}")
        if origin and cls in (PathClass.M4_MACRO, PathClass.AUTOTOOLS_HELPER):
            sev = Severity.INFO if d.status == Status.ONLY_IN_TARBALL else Severity.LOW
            msg = f"byte-identical to trusted toolchain copy {origin}"
            evidence.append(f"trusted:{origin}")
        elif cls == PathClass.SOURCE and d.status == Status.ONLY_IN_TARBALL:
            parent = _generated_from_git_source(d.path, git)
            template = _template_in_git(d.path, git)
            copy_of = git_by_hash.get(d.tarball.sha256) if d.tarball and d.tarball.sha256 else None
            if copy_of:
                sev = Severity.LOW
                msg = f"byte-identical to {copy_of} in git (copied or renamed at release time)"
                evidence.append(f"same-content-as:{copy_of}")
            elif template and matches_template(git.entries[template].content, d.tarball.content):
                sev = Severity.LOW
                msg = f"{template} (in git) with only @VAR@ placeholders filled in"
                evidence.append(f"template:{template}")
            elif parent:
                sev = Severity.LOW
                msg = f"probably generated from {parent} (in git); verify by regenerating"
                evidence.append(f"generated-from:{parent}")
        elif cls == PathClass.SOURCE and d.status == Status.DIFFERS:
            stamps = release_stamp_changes(d.git.content, d.tarball.content)
            if stamps:
                sev = Severity.LOW
                msg = "only #define values changed to string/number literals (release version/date stamping)"
                evidence += [f"define:{neutralize_value(x)}" for x in stamps[:10]]
        if d.tarball is not None and d.tarball.sha256:
            evidence.append(f"tarball-sha256:{d.tarball.sha256}")
        if d.git is not None and d.git.sha256:
            evidence.append(f"git-sha256:{d.git.sha256}")
        findings.append(Finding(rule, sev, d.path, d.status.value, cls.value, msg, tuple(evidence)))
    return findings


def neutralize_value(text: str, limit: int = 120) -> str:
    out = "".join(ch if ch.isprintable() else "?" for ch in text[:limit])
    return out + ("..." if len(text) > limit else "")


def problems_to_findings(problems: list[Problem], side: str) -> list[Finding]:
    out = []
    for pr in problems:
        rule = _PROBLEM_RULES.get(pr.code)
        if rule is None:
            continue
        msg = f"{side}: {pr.code} ({pr.detail})"
        out.append(Finding(rule[0], rule[1], pr.path, "unsafe", "archive", msg))
    return out
