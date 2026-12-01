"""Content heuristics for build-time files that drifted between the git tag and the tarball.

Path classes (classify.py) say *where* something unreviewed appeared. These rules look *inside*
the drifted build-time files for the mechanics CVE-2024-3094 relied on, generalised:

- the trigger read data out of a test fixture that was committed to git as an inert "test file"
  (GHSA-rxwq-x6h5-x525: the extra .m4 files "extract a prebuilt object file from one of the test
  archives"), so build logic that references a fixture nobody's reviewed build logic references
  is the core signal (TTA200/TTA201);
- turning a fixture into code needs byte-level transforms: character substitution (``tr`` with a
  permuted set), byte slicing (``head -c``, ``tail -c``, ``dd skip=``), and decoding piped into a
  shell or ``eval`` (TTA202-TTA204).

Only text the reviewer never saw is scanned: the whole file when it exists only in the tarball,
and only the *added* lines when a tracked file differs. Files byte-identical to a trusted
toolchain copy are skipped. Every rule's known false positives are listed in docs/RULES.md.
"""

from __future__ import annotations

import math
import posixpath
import re
from collections import Counter
from dataclasses import dataclass

from .classify import Finding, PathClass, Severity, classify_path
from .model import Delta, Entry, Status, Tree
from .trust import TrustStore

_BUILD_TIME = frozenset(
    {
        PathClass.M4_MACRO,
        PathClass.BUILD_LOGIC,
        PathClass.AUTOTOOLS_GENERATED,
        PathClass.AUTOTOOLS_HELPER,
        PathClass.OTHER,
    }
)
_SHELL_SUFFIXES = (".sh", ".bash")
SNIPPET_CHARS = 160
_MIN_BASENAME = 6

# Magic numbers of compressed/archived data (xz, lzma-alone, gzip, bzip2, zstd, zip, 7z).
_MAGIC = (
    b"\xfd7zXZ\x00",
    b"\x5d\x00\x00",
    b"\x1f\x8b",
    b"BZh",
    b"\x28\xb5\x2f\xfd",
    b"PK\x03\x04",
    b"7z\xbc\xaf",
)

_SLICE = re.compile(
    r"""(?<![\w$-])(?:head|tail)\s+(?:-c\s*\+?\S|--bytes)"""
    r"""|(?<![\w$-])dd\b[^|;\n]*\b(?:skip|iseek|count|bs|ibs)="""
    r"""|(?<![\w$-])cut\s+-b""",
)
# Decoding/decompression only (compressing with ``gzip -c`` is normal ``make dist`` output).
_DECODER = re.compile(
    r"(?<![\w$-])(?:unxz|xzcat|unlzma|lzcat|gunzip|zcat|bunzip2|bzcat|unzstd|zstdcat|uudecode)(?![\w-])"
    r"|(?<![\w$-])(?:xz|lzma|gzip|bzip2|zstd|base64|openssl)\b[^|;\n]*?\s(?:-[a-zA-Z]*d[a-zA-Z]*|--decompress"
    r"|--decode|--uncompress)(?![\w-])"
)
_PIPE_TO_SHELL = re.compile(r"\|\s*(?:/usr)?(?:/bin/)?(?:ba|da|k|z)?sh\b|\|\s*\$\{?(?:SHELL|CONFIG_SHELL)\b")
_EVAL_SUBST = re.compile(r"\beval\s+[\"']?(?:\$\(|`)")
_COMMAND_SEP = re.compile(r";|&&|\|\||\n")


def decode_to_shell(line: str) -> str | None:
    """Return the decoder match if its output is piped into a shell later in the same pipeline,
    or if it runs inside a command substitution that ``eval`` executes. Checked per shell command
    (split on ``;``, ``&&``, ``||``) so unrelated commands on one logical line do not combine."""
    for cmd in _COMMAND_SEP.split(line):
        for m in _DECODER.finditer(cmd):
            if _PIPE_TO_SHELL.search(cmd, m.end()):
                return m.group(0)
            ev = _EVAL_SUBST.search(cmd)
            if ev and ev.end() <= m.start():
                return m.group(0)
    return None


_TR = re.compile(
    r"""(?<![\w$-])tr\s+((?:-[A-Za-z]+\s+)*)"""
    r"""("(?:[^"\\]|\\.)*"|'[^']*'|[^\s|;'"`)]+)\s+"""
    r"""("(?:[^"\\]|\\.)*"|'[^']*'|[^\s|;'"`)]+)"""
)


def neutralize(text: str, limit: int = SNIPPET_CHARS) -> str:
    """Bound a snippet and replace control/non-printable characters, so tarball content cannot
    inject terminal escapes or forge report lines."""
    text = text.strip()
    out = "".join(ch if ch.isprintable() else "?" for ch in text[:limit])
    return out + ("..." if len(text) > limit else "")


def _expand_tr_set(raw: str) -> str | None:
    """Expand a ``tr`` operand (quotes, escapes, a-z ranges). None if it uses classes like
    [:alpha:] or anything we would have to guess about."""
    if raw[:1] in "\"'" and raw[-1:] == raw[:1]:
        raw = raw[1:-1]
    if "[:" in raw or "[=" in raw or "$" in raw or "`" in raw:
        return None
    chars: list[tuple[str, bool]] = []  # (char, escaped)
    i = 0
    escapes = {"t": "\t", "n": "\n", "r": "\r", "\\": "\\", "-": "-", "'": "'", '"': '"'}
    while i < len(raw):
        c = raw[i]
        if c == "\\" and i + 1 < len(raw):
            m = re.match(r"[0-7]{1,3}", raw[i + 1 :])
            if m:
                chars.append((chr(int(m.group(0), 8)), True))
                i += 1 + len(m.group(0))
                continue
            chars.append((escapes.get(raw[i + 1], raw[i + 1]), True))
            i += 2
            continue
        chars.append((c, False))
        i += 1
    out: list[str] = []
    j = 0
    while j < len(chars):
        c, _ = chars[j]
        if j + 2 < len(chars) and chars[j + 1] == ("-", False) and ord(chars[j + 2][0]) >= ord(c):
            out.extend(chr(k) for k in range(ord(c), ord(chars[j + 2][0]) + 1))
            j += 3
            continue
        out.append(c)
        j += 1
    return "".join(out)


def tr_is_permutation(line: str) -> str | None:
    """Return the matched ``tr`` call if it maps a set onto a reordering of itself: a byte
    substitution cipher. Case conversion (``tr a-z A-Z``) and deletion (``tr -d``) are not."""
    for m in _TR.finditer(line):
        if m.group(1).strip():
            continue  # -d, -s, -c ... change the semantics; not a plain mapping
        s1, s2 = _expand_tr_set(m.group(2)), _expand_tr_set(m.group(3))
        if s1 is None or s2 is None or len(s1) < 3 or s1 == s2:
            continue
        if sorted(s1) == sorted(s2) and len(set(s1)) == len(s1):
            return m.group(0)
    return None


def is_binary(entry: Entry) -> bool:
    """Compressed, NUL-containing or high-entropy content. Content too large to keep in memory is
    treated as binary: an unknown fixture must not lower a finding."""
    data = entry.content
    if data is None:
        return True
    head = data[:8192]
    if not head:
        return False
    if head.startswith(_MAGIC) or b"\x00" in head:
        return True
    if len(head) < 256:
        return False
    counts = Counter(head)
    entropy = -sum(n / len(head) * math.log2(n / len(head)) for n in counts.values())
    return entropy > 7.0


@dataclass(frozen=True)
class _Fixture:
    path: str
    binary: bool
    tokens: tuple[str, ...]


def _fixtures(tarball: Tree) -> list[_Fixture]:
    out = []
    for path, e in sorted(tarball.entries.items()):
        if classify_path(path) != PathClass.TEST_FIXTURE or e.sha256 is None:
            continue
        name = posixpath.basename(path)
        tokens = [path]
        if len(name) >= _MIN_BASENAME:
            tokens.append(name)
        out.append(_Fixture(path, is_binary(e), tuple(tokens)))
    return out


def _token_re(token: str) -> re.Pattern[str]:
    return re.compile(r"(?<![\w.-])" + re.escape(token) + r"(?![\w.-])")


def _logical_lines(text: str) -> list[tuple[int, str]]:
    """Join backslash-continued lines; keep the starting line number."""
    out: list[tuple[int, str]] = []
    buf: list[str] = []
    start = 1
    for no, line in enumerate(text.splitlines(), 1):
        if not buf:
            start = no
        if line.endswith("\\"):
            buf.append(line[:-1])
            continue
        buf.append(line)
        out.append((start, " ".join(buf)))
        buf = []
    if buf:
        out.append((start, " ".join(buf)))
    return out


def _decode(entry: Entry | None) -> str | None:
    if entry is None or entry.content is None or b"\x00" in entry.content[:8192]:
        return None
    return entry.content.decode("utf-8", errors="replace")


def _scannable(path: str, cls: PathClass, entry: Entry) -> bool:
    if cls in _BUILD_TIME:
        return True
    if cls == PathClass.SOURCE:
        return path.endswith(_SHELL_SUFFIXES) or (entry.content or b"")[:2] == b"#!"
    return False


def _unreviewed_lines(d: Delta) -> list[tuple[int, str]] | None:
    text = _decode(d.tarball)
    if text is None:
        return None
    lines = _logical_lines(text)
    if d.status == Status.DIFFERS:
        old = _decode(d.git)
        if old is not None:
            seen = {ln for _, ln in _logical_lines(old)}
            lines = [(no, ln) for no, ln in lines if ln not in seen]
    return lines


# Files pulled into build logic by an include directive (automake/make ``include``, CMake
# ``include()``, m4 ``m4_include``/``sinclude``). curl's tests/certs/Makefile.am and libssh2's
# tests/Makefile.am list their fixtures in an included ``Makefile.inc``: that text is reviewed
# build logic even though its name is not a build-logic name.
_INCLUDE = re.compile(
    r"""^[ \t]*-?s?include[ \t]+([^\s#]+)"""
    r"""|\binclude\(\s*"?([^)\s"]+)"?"""
    r"""|\b(?:m4_)?s?include\(\s*\[?([^\])\s]+)\]?\s*\)""",
    re.M,
)
_DIR_VARS = (
    ("$(top_srcdir)/", ""),
    ("${top_srcdir}/", ""),
    ("$(srcdir)/", None),
    ("${srcdir}/", None),
    ("${CMAKE_SOURCE_DIR}/", ""),
    ("${PROJECT_SOURCE_DIR}/", ""),
    ("${CMAKE_CURRENT_SOURCE_DIR}/", None),
    ("${CMAKE_CURRENT_LIST_DIR}/", None),
)
_MAX_INCLUDED = 2000


def resolve_include(including: str, target: str, from_top: bool = False) -> str | None:
    """Repository path of an include target, or None if it cannot be resolved statically.
    m4 includes are relative to the top source directory (aclocal/autoconf run there)."""
    base = "" if from_top else posixpath.dirname(including)
    for var, root in _DIR_VARS:
        if target.startswith(var):
            target = target[len(var) :]
            base = base if root is None else root
            break
    if "$" in target or "@" in target or not target:
        return None
    path = posixpath.normpath(posixpath.join(base, target))
    return None if path.startswith("../") or path == ".." else path


def reviewed_build_files(git: Tree) -> list[str]:
    """Build logic in git plus every git file it includes (transitively, bounded)."""
    todo = sorted(p for p in git.entries if classify_path(p) == PathClass.BUILD_LOGIC)
    seen = set(todo)
    i = 0
    while i < len(todo) and len(seen) < _MAX_INCLUDED:
        path = todo[i]
        i += 1
        text = _decode(git.entries[path]) or ""
        for m in _INCLUDE.finditer(text):
            raw = next(g for g in m.groups() if g)
            target = resolve_include(path, raw, from_top=m.group(3) is not None)
            if target and target in git.entries and target not in seen:
                seen.add(target)
                todo.append(target)
    return todo


def _reviewed_text(git: Tree) -> str:
    """All build logic that a reviewer of the git tag could have read."""
    return "\n".join(_decode(git.entries[p]) or "" for p in reviewed_build_files(git))


def scan(deltas: list[Delta], tarball: Tree, git: Tree, trust: TrustStore | None = None) -> list[Finding]:
    trust = trust or TrustStore()
    fixtures = _fixtures(tarball)
    reviewed = _reviewed_text(git)
    unreviewed_fixtures = [
        (fx, [_token_re(t) for t in fx.tokens])
        for fx in fixtures
        if not any(_token_re(t).search(reviewed) for t in fx.tokens)
    ]
    fixture_dirs = sorted({posixpath.dirname(fx.path) for fx in fixtures} - {""})
    unreviewed_dirs = [(fd, _token_re(fd)) for fd in fixture_dirs if not _token_re(fd).search(reviewed)]
    findings: list[Finding] = []
    for d in deltas:
        if d.status not in (Status.ONLY_IN_TARBALL, Status.DIFFERS) or d.tarball is None:
            continue
        if d.tarball.sha256 is None or d.expected_by_gitattributes:
            continue
        cls = classify_path(d.path)
        if not _scannable(d.path, cls, d.tarball) or trust.origin(d.tarball.sha256):
            continue
        if d.tarball.content is None:
            findings.append(
                Finding(
                    "TTA209",
                    Severity.MEDIUM,
                    d.path,
                    d.status.value,
                    cls.value,
                    f"build-time file too large to scan ({d.tarball.size} bytes); review manually",
                )
            )
            continue
        lines = _unreviewed_lines(d)
        if not lines:
            continue
        findings += _scan_lines(d, cls, lines, unreviewed_fixtures, unreviewed_dirs)
    return findings


def _scan_lines(d: Delta, cls: PathClass, lines, unreviewed_fixtures, unreviewed_dirs) -> list[Finding]:
    def mk(rule, sev, msg, ev):
        return Finding(rule, sev, d.path, d.status.value, cls.value, msg, tuple(ev))

    transforms: list[str] = []
    out: list[Finding] = []
    first: dict[str, tuple[int, str, str]] = {}
    for no, line in lines:
        perm = tr_is_permutation(line)
        if perm and "tr" not in first:
            first["tr"] = (no, perm, line)
        sl = _SLICE.search(line)
        if sl and "slice" not in first:
            first["slice"] = (no, sl.group(0), line)
        dec = decode_to_shell(line)
        if dec and "shell" not in first:
            first["shell"] = (no, dec, line)
    labels = {
        "tr": (
            "TTA202",
            Severity.HIGH,
            "tr maps a character set onto a permutation of itself (byte substitution)",
        ),
        "slice": (
            "TTA203",
            Severity.LOW,
            "byte-level slicing of file data (head -c / tail -c / dd / cut -b)",
        ),
        "shell": ("TTA204", Severity.HIGH, "decoded or decompressed data is piped into a shell or eval"),
    }
    for key, (no, match, line) in first.items():
        rule, sev, msg = labels[key]
        transforms.append(f"{rule}@{no}")
        out.append(
            mk(
                rule,
                sev,
                msg,
                [f"line:{no}", f"match:{neutralize(match, 60)}", f"snippet:{neutralize(line)}"],
            )
        )

    named = False
    for fx, pats in unreviewed_fixtures:
        hit = next(((no, line) for no, line in lines if any(p.search(line) for p in pats)), None)
        if hit is None:
            continue
        no, line = hit
        named = True
        ev = [f"fixture:{fx.path}", f"line:{no}", f"snippet:{neutralize(line)}"]
        if transforms:
            ev.append("with:" + ",".join(transforms))
        if fx.binary:
            out.append(
                mk(
                    "TTA200",
                    Severity.CRITICAL,
                    "unreviewed build-time code references a binary test fixture that no build logic in git "
                    "references (the CVE-2024-3094 pattern)",
                    ev,
                )
            )
        else:
            out.append(
                mk(
                    "TTA201",
                    Severity.HIGH,
                    "unreviewed build-time code references a test fixture that no build logic in git "
                    "references",
                    ev,
                )
            )
    if not named and transforms:
        # Names can be built at run time (globs, concatenation): a fixture *directory* reference
        # plus a byte transform in the same unreviewed file is enough to escalate.
        for fd, pat in unreviewed_dirs:
            hit = next(((no, line) for no, line in lines if pat.search(line)), None)
            if hit:
                ev = [f"fixture-dir:{fd}", f"line:{hit[0]}", f"snippet:{neutralize(hit[1])}"]
                ev.append("with:" + ",".join(transforms))
                msg = "unreviewed build-time code references a test-fixture directory and transforms bytes"
                out.append(mk("TTA205", Severity.HIGH, msg, ev))
                break
    return out
