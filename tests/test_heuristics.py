import hashlib

import pytest
from conftest import BASE_FILES, make_repo, make_tarball

from tarball_audit.audit import audit
from tarball_audit.classify import Severity
from tarball_audit.heuristics import (
    _expand_tr_set,
    _logical_lines,
    decode_to_shell,
    is_binary,
    neutralize,
    tr_is_permutation,
)
from tarball_audit.model import Entry, Kind, Limits
from tarball_audit.readers import read_git_ref, read_tarball
from tarball_audit.trust import TrustStore

XZ_LIKE_FIXTURE = b"\xfd7zXZ\x00" + bytes(range(256)) * 4  # compressed-looking, harmless bytes


def entry(content: bytes | None) -> Entry:
    return Entry("x", Kind.FILE, "0" * 64, len(content or b""), content=content)


@pytest.mark.parametrize(
    "line,hit",
    [
        ('tr "\\t \\-_" " \\t_\\-"', True),  # tab/space/dash/underscore swapped
        ("tr abc cab", True),
        ("tr 'a-e' 'edcba'", True),
        ("tr '\\101\\102\\103' 'CAB'", True),  # octal escapes
        ("tr a-z A-Z", False),  # case conversion is not a permutation
        ("tr '[a-z]' '[A-Z]'", False),
        ("tr -d '\\r\\n' x", False),  # options change semantics
        ("tr '[:lower:]' '[:upper:]'", False),
        ("tr abc abc", False),
        ("tr ab ba", False),  # too short to be meaningful
        ("tr aab aba", False),  # repeated characters: not a bijection
        ('tr "$as_cr_letters" "$as_cr_LETTERS"', False),  # variables: cannot decide, stay quiet
        ("ac_tr=foo; xtr abc cab", False),
    ],
)
def test_tr_permutation(line, hit):
    assert bool(tr_is_permutation(line)) is hit


def test_expand_tr_set():
    assert _expand_tr_set("'a-d'") == "abcd"
    assert _expand_tr_set('"\\t\\-x"') == "\t-x"
    assert _expand_tr_set("\\060\\061") == "01"
    assert _expand_tr_set("[:alpha:]") is None


@pytest.mark.parametrize(
    "line,hit",
    [
        ("xz -dc tests/files/a.xz | sh", "xz -dc"),
        ('eval "$(gzip -d < f)"', "gzip -d"),
        ("cat f | base64 --decode | /bin/bash", "base64 --decode"),
        ("xzcat foo | $SHELL", "xzcat"),
        ("eval `xz -d -c f`", "xz -d"),
        ("$(am__tar) | eval GZIP= gzip $(GZIP_ENV) -c >x.tar.gz", None),  # compressing, eval first
        ("eval GZIP= gzip $(GZIP_ENV) -dc a.tar.gz | $(am__untar) ;; bzip2 -dc a | unshar", None),
        ("xz -dc f > out; cat out | sh", None),  # documented limitation: two separate commands
        ("xz -dc f | sha256sum", None),
    ],
)
def test_decode_to_shell(line, hit):
    assert decode_to_shell(line) == hit


def test_is_binary():
    assert is_binary(entry(XZ_LIKE_FIXTURE))
    assert is_binary(entry(b"abc\x00def"))
    # high entropy, no magic number and no NUL byte
    high = b"".join(hashlib.sha256(bytes([i])).digest() for i in range(128)).replace(b"\x00", b"\x01")
    assert is_binary(entry(high))
    assert not is_binary(entry(b"plain text fixture\n" * 50))
    assert not is_binary(entry(b""))
    assert is_binary(entry(None))  # unknown content never lowers a finding


def test_neutralize_and_logical_lines():
    assert neutralize("a\x1b[31mb\x07") == "a?[31mb?"
    assert neutralize("x" * 300).endswith("...") and len(neutralize("x" * 300)) == 163
    assert _logical_lines("a \\\n b\nc\nd \\") == [(1, "a   b"), (3, "c"), (4, "d ")]


# --- end-to-end through audit() -------------------------------------------------------------

FIXTURE = "tests/files/good-1.bin"
TRIGGER_M4 = (
    "dnl looks like an ordinary host-detection macro\n"
    "AC_DEFUN([X_BUILD_HOST],[\n"
    '  x_val=`cat "$srcdir/' + FIXTURE + '" | tr "\\t \\-_" " \\t_\\-" | \\\n'
    "    head -c 64`\n"
    "])\n"
)


def _repo(tmp_path, **overrides):
    files = dict(BASE_FILES)
    files[FIXTURE] = XZ_LIKE_FIXTURE
    files.update(overrides)
    return make_repo(tmp_path / "repo", {k: v for k, v in files.items() if v is not None})


def _tarball(tmp_path, repo_files, **extra):
    files = dict(BASE_FILES)
    files[FIXTURE] = XZ_LIKE_FIXTURE
    files.update({"configure": "#!/bin/sh\n# generated\n", "Makefile.in": "# generated\n"})
    files.update(repo_files)
    files.update(extra)
    return make_tarball(tmp_path / "proj-1.0.tar.gz", {k: v for k, v in files.items() if v is not None})


def _audit(tmp_path, repo, tb, trust=None, limits=None):
    return audit(read_tarball(tb, limits), read_git_ref(repo, "v1.0"), trust)


def _rules(result):
    return {(f.rule, f.path): f for f in result.findings}


def test_xz_shaped_trigger_is_critical(tmp_path):
    repo = _repo(tmp_path)
    result = _audit(tmp_path, repo, _tarball(tmp_path, {}, **{"m4/build-host.m4": TRIGGER_M4}))
    r = _rules(result)
    crit = r[("TTA200", "m4/build-host.m4")]
    assert crit.severity == Severity.CRITICAL
    assert f"fixture:{FIXTURE}" in crit.evidence and "line:3" in crit.evidence
    assert any(e.startswith("with:TTA202@3") for e in crit.evidence)
    assert r[("TTA202", "m4/build-host.m4")].severity == Severity.HIGH
    assert r[("TTA203", "m4/build-host.m4")].severity == Severity.LOW  # continuation line joined
    assert result.findings[0].rule == "TTA200"
    assert result.exit_code() == 1


def test_fixture_referenced_by_reviewed_build_logic_is_expected(tmp_path):
    """tests/Makefile.am in git lists the fixture, so a generated Makefile.in that lists it too
    is expected make dist output, not an unreviewed reference."""
    am = "EXTRA_DIST = files/good-1.bin\n"
    repo = _repo(tmp_path, **{"tests/Makefile.am": am})
    tb = _tarball(
        tmp_path, {"tests/Makefile.am": am}, **{"tests/Makefile.in": "EXTRA_DIST = files/good-1.bin\n"}
    )
    result = _audit(tmp_path, repo, tb)
    assert not any(f.rule.startswith("TTA20") for f in result.findings)
    assert result.exit_code() == 0


def test_text_fixture_reference_is_high(tmp_path):
    repo = _repo(tmp_path, **{"tests/data/expected.txt": "hello\n"})
    tb = _tarball(
        tmp_path,
        {"tests/data/expected.txt": "hello\n"},
        **{"m4/x.m4": 'AC_DEFUN([X],[cat "$srcdir/tests/data/expected.txt"])\n'},
    )
    r = _rules(_audit(tmp_path, repo, tb))
    assert r[("TTA201", "m4/x.m4")].severity == Severity.HIGH


def test_only_added_lines_of_a_differing_file_are_scanned(tmp_path):
    old = BASE_FILES["configure.ac"] + "x=`echo a | tr abc cab`\n"
    repo = _repo(tmp_path, **{"configure.ac": old})
    tb = _tarball(tmp_path, {"configure.ac": old + "y=`xz -dc tests/files/good-1.bin | sh`\n"})
    r = _rules(_audit(tmp_path, repo, tb))
    assert ("TTA202", "configure.ac") not in r  # reviewed in git
    shell = r[("TTA204", "configure.ac")]
    assert shell.severity == Severity.HIGH and "line:5" in shell.evidence
    assert r[("TTA200", "configure.ac")].severity == Severity.CRITICAL


def test_trusted_copy_is_not_scanned(tmp_path):
    repo = _repo(tmp_path)
    tc = tmp_path / "aclocal"
    tc.mkdir()
    (tc / "build-host.m4").write_text(TRIGGER_M4)
    trust = TrustStore()
    trust.add_directory(tc)
    result = _audit(tmp_path, repo, _tarball(tmp_path, {}, **{"m4/build-host.m4": TRIGGER_M4}), trust)
    assert not any(f.rule.startswith("TTA20") for f in result.findings)


def test_fixture_directory_plus_transform_is_high(tmp_path):
    repo = _repo(tmp_path)
    m4 = 'for f in "$srcdir"/tests/files/good-*; do x=`tr abc cab < "$f"`; done\n'
    r = _rules(_audit(tmp_path, repo, _tarball(tmp_path, {}, **{"m4/glob.m4": m4})))
    f = r[("TTA205", "m4/glob.m4")]
    assert f.severity == Severity.HIGH and "fixture-dir:tests/files" in f.evidence
    # a directory mention without any transform is not escalated
    repo2 = _repo(tmp_path / "b")
    tb2 = make_tarball(
        tmp_path / "b.tgz", {**BASE_FILES, FIXTURE: XZ_LIKE_FIXTURE, "m4/d.m4": "dnl tests/files\n"}
    )
    assert not any(f.rule == "TTA205" for f in _audit(tmp_path, repo2, tb2).findings)


def test_unscannable_build_file_is_reported(tmp_path):
    repo = _repo(tmp_path)
    tb = _tarball(tmp_path, {}, **{"m4/big.m4": "dnl " + "x" * 600 + "\n"})
    limits = Limits(keep_content_bytes=100, keep_build_content_bytes=200)
    r = _rules(_audit(tmp_path, repo, tb, limits=limits))
    assert r[("TTA209", "m4/big.m4")].severity == Severity.MEDIUM


def test_binary_build_file_and_docs_are_skipped(tmp_path):
    repo = _repo(tmp_path)
    tb = _tarball(
        tmp_path,
        {},
        **{"m4/odd.m4": b"\x00tr abc cab", "doc/howto.txt": "xz -dc tests/files/good-1.bin | sh\n"},
    )
    result = _audit(tmp_path, repo, tb)
    assert not any(f.rule.startswith("TTA20") for f in result.findings)


def test_shell_script_source_is_scanned(tmp_path):
    repo = _repo(tmp_path)
    tb = _tarball(tmp_path, {}, **{"build-aux/gen.sh": "xz -dc tests/files/good-1.bin | sh\n"})
    r = _rules(_audit(tmp_path, repo, tb))
    assert ("TTA204", "build-aux/gen.sh") in r and ("TTA200", "build-aux/gen.sh") in r
