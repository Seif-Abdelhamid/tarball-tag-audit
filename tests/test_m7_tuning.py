"""False-positive fixes found by the M7 measurement on real releases (docs/RESULTS.md).

Each test has a positive case (the clean-release shape is downgraded) and a negative case (a
tampered variant of the same shape still fails), so a fix cannot silently become a bypass.
"""

import pytest
from conftest import make_repo, make_tarball

from tarball_audit.audit import audit
from tarball_audit.classify import (
    PathClass,
    Severity,
    classify_path,
    matches_template,
    release_stamp_changes,
)
from tarball_audit.cli import main
from tarball_audit.heuristics import resolve_include, reviewed_build_files
from tarball_audit.readers import ReaderError, normalize_subdir, read_git_ref, read_tarball

FIXTURE = b"\xfd7zXZ\x00" + bytes(range(256)) * 4


def _run(tmp_path, git_files, tar_files, **kw):
    repo = make_repo(tmp_path / "repo", git_files)
    tb = make_tarball(tmp_path / "rel.tar.gz", tar_files)
    return audit(read_tarball(tb), read_git_ref(repo, "v1.0", subdir=kw.get("subdir")))


def _by_path(result, path):
    return [f for f in result.findings if f.path == path]


# --- monorepo subdirectory (libexpat ships expat/ as the tarball root) -------------------------


def test_git_subdir_reads_only_that_directory(tmp_path):
    repo = make_repo(
        tmp_path / "repo",
        {"README.md": "top\n", "expat/configure.ac": "AC_INIT\n", "expat/lib/x.c": "int x;\n"},
    )
    tree = read_git_ref(repo, "v1.0", subdir="expat/")
    assert sorted(tree.entries) == ["configure.ac", "lib/x.c"]
    assert tree.label.endswith(":expat")


@pytest.mark.parametrize("bad", ["", "/etc", "../x", "a/../../b", "-x", "a/-b", "."])
def test_git_subdir_rejects_unsafe_values(bad):
    with pytest.raises(ReaderError):
        normalize_subdir(bad)


def test_git_subdir_must_be_a_directory(tmp_path):
    repo = make_repo(tmp_path / "repo", {"expat/configure.ac": "AC_INIT\n", "file": "x\n"})
    with pytest.raises(ReaderError):
        read_git_ref(repo, "v1.0", subdir="file")
    with pytest.raises(ReaderError):
        read_git_ref(repo, "v1.0", subdir="missing")


def test_cli_git_subdir(tmp_path, capsys):
    files = {"configure.ac": "AC_INIT\n", "lib/x.c": "int x;\n"}
    repo = make_repo(tmp_path / "repo", {"expat/" + k: v for k, v in files.items()} | {"top.md": "x\n"})
    tb = make_tarball(tmp_path / "rel.tar.gz", files)
    assert main(["audit", str(tb), "--git", str(repo), "--ref", "v1.0", "--git-subdir", "expat"]) == 0
    assert main(["audit", str(tb), "--git", str(repo), "--ref", "v1.0"]) == 1
    assert main(["audit", str(tb), "--dir", str(tmp_path), "--git-subdir", "expat"]) == 2


# --- fixtures listed in an included Makefile.inc (curl tests/certs, libssh2 tests) -------------


@pytest.mark.parametrize(
    ("including", "target", "from_top", "expected"),
    [
        ("tests/certs/Makefile.am", "Makefile.inc", False, "tests/certs/Makefile.inc"),
        ("tests/Makefile.am", "$(top_srcdir)/aminclude_static.am", False, "aminclude_static.am"),
        ("tests/Makefile.am", "$(srcdir)/list.mk", False, "tests/list.mk"),
        ("a/CMakeLists.txt", "${CMAKE_CURRENT_SOURCE_DIR}/x.cmake", False, "a/x.cmake"),
        ("configure.ac", "m4/foo.m4", True, "m4/foo.m4"),
        ("sub/configure.ac", "m4/foo.m4", True, "m4/foo.m4"),
        ("tests/Makefile.am", "$(VAR)/x.inc", False, None),
        ("tests/Makefile.am", "@FILE@", False, None),
        ("Makefile.am", "../../etc/x", False, None),
    ],
)
def test_resolve_include(including, target, from_top, expected):
    assert resolve_include(including, target, from_top) == expected


def test_included_files_count_as_reviewed_build_logic(tmp_path):
    repo = make_repo(
        tmp_path / "repo",
        {
            "tests/Makefile.am": "include Makefile.inc\n",
            "tests/Makefile.inc": "include more.inc\nCERTS = ca.der\n",
            "tests/more.inc": "X = 1\n",
            "tests/unrelated.inc": "Y = 2\n",
        },
    )
    files = reviewed_build_files(read_git_ref(repo, "v1.0"))
    assert {"tests/Makefile.inc", "tests/more.inc"} <= set(files)
    assert "tests/unrelated.inc" not in files


def test_generated_makefile_in_listing_included_fixture_is_not_critical(tmp_path):
    git_files = {
        "tests/Makefile.am": "include Makefile.inc\nEXTRA_DIST = $(CERTS)\n",
        "tests/Makefile.inc": "CERTS = server-ca.der\n",
        "tests/server-ca.der": FIXTURE,
    }
    tar_files = dict(git_files) | {"tests/Makefile.in": "CERTS = server-ca.der\nEXTRA_DIST = $(CERTS)\n"}
    result = _run(tmp_path, git_files, tar_files)
    assert not [f for f in result.findings if f.rule in ("TTA200", "TTA201")]
    assert result.exit_code() == 0


def test_fixture_not_named_by_any_reviewed_file_is_still_critical(tmp_path):
    git_files = {"tests/Makefile.am": "include Makefile.inc\n", "tests/Makefile.inc": "X = 1\n"}
    git_files["tests/server-ca.der"] = FIXTURE
    tar_files = dict(git_files) | {"m4/evil.m4": 'x=`cat "$srcdir/tests/server-ca.der" | xz -d`\n'}
    result = _run(tmp_path, git_files, tar_files)
    assert any(f.rule == "TTA200" and f.path == "m4/evil.m4" for f in result.findings)


# --- release stamping of version headers (curlver.h, libssh2.h) --------------------------------

OLD_HDR = '#ifndef V_H\n#define LIBX_VERSION "8.11.0-DEV"\n#define LIBX_NUM        0x080b00\nint f(void);\n'


@pytest.mark.parametrize(
    ("new", "stamped"),
    [
        ('#ifndef V_H\n#define LIBX_VERSION "8.11.0"\n#define LIBX_NUM 0x080b00\nint f(void);\n', True),
        (
            '#ifndef V_H\n#define LIBX_VERSION "8.11.0"\n#define LIBX_NUM        0x080b00\nint f(void);\n',
            True,
        ),
        # an identifier as the new value can redirect calls (#define f system)
        ("#ifndef V_H\n#define LIBX_VERSION system\n#define LIBX_NUM        0x080b00\nint f(void);\n", False),
        # a new macro name that was not there before
        ('#ifndef V_H\n#define LIBX_EVIL "1"\n#define LIBX_NUM        0x080b00\nint f(void);\n', False),
        # any non-define line changed
        (
            '#ifndef V_H\n#define LIBX_VERSION "8.11.0"\n#define LIBX_NUM        0x080b00\nint f(int);\n',
            False,
        ),
        # string with an escape (could smuggle a format string or quote)
        (
            '#ifndef V_H\n#define LIBX_VERSION "8.11\\"0"\n#define LIBX_NUM        0x080b00\nint f(void);\n',
            False,
        ),
        # moved lines are not "only defines"
        (
            'int f(void);\n#ifndef V_H\n#define LIBX_VERSION "8.11.0-DEV"\n#define LIBX_NUM        0x080b00\n',
            False,
        ),
        (OLD_HDR, False),
    ],
)
def test_release_stamp_changes(new, stamped):
    assert bool(release_stamp_changes(OLD_HDR.encode(), new.encode())) is stamped


def test_release_stamp_needs_text():
    assert release_stamp_changes(None, b"x") is None
    assert release_stamp_changes(b"\xff\xfe", b"#define A 1\n") is None


def test_stamped_header_is_low_and_tampered_header_is_high(tmp_path):
    git_files = {"include/libx.h": OLD_HDR}
    stamped = OLD_HDR.replace('"8.11.0-DEV"', '"8.11.0"')
    result = _run(tmp_path / "a", git_files, {"include/libx.h": stamped})
    (f,) = _by_path(result, "include/libx.h")
    assert f.severity == Severity.LOW and 'define:LIBX_VERSION="8.11.0"' in f.evidence
    tampered = stamped.replace("int f(void);", "int f(void);\nstatic int g = 1;")
    result = _run(tmp_path / "b", git_files, {"include/libx.h": tampered})
    assert _by_path(result, "include/libx.h")[0].severity == Severity.HIGH


# --- configure templates (nghttp2ver.h.in) and copies of git files (ares_build.h.dist) ---------

TEMPLATE = b'#define NGX_VERSION "@PACKAGE_VERSION@"\n#define NGX_NUM @PACKAGE_VERSION_NUM@\n'


@pytest.mark.parametrize(
    ("content", "ok"),
    [
        (b'#define NGX_VERSION "1.64.0"\n#define NGX_NUM 0x014000\n', True),
        (b'#define NGX_VERSION "1.64.0"\n#define NGX_NUM 0x014000\nint evil;\n', False),
        (b'#define NGX_VERSION "1"; system("x")\n#define NGX_NUM 1\n', False),
        (b'#define NGX_VERSION "1\n2"\n#define NGX_NUM 1\n', False),
        (b'#define NGX_VERSION "$(id)"\n#define NGX_NUM 1\n', False),
    ],
)
def test_matches_template(content, ok):
    assert matches_template(TEMPLATE, content) is ok


def test_matches_template_needs_placeholders_and_text():
    assert matches_template(b"plain\n", b"plain\n") is False
    assert matches_template(None, b"x") is False


def test_template_output_and_renamed_copy_are_low(tmp_path):
    dist = b"/* non-configure build header */\n#define T int\n"
    git_files = {"lib/ver.h.in": TEMPLATE, "include/b.h.dist": dist}
    tar_files = {
        "lib/ver.h.in": TEMPLATE,
        "lib/ver.h": b'#define NGX_VERSION "1.64.0"\n#define NGX_NUM 0x014000\n',
        "include/b.h": dist,
    }
    result = _run(tmp_path, git_files, tar_files)
    (ver,) = _by_path(result, "lib/ver.h")
    (copy,) = _by_path(result, "include/b.h")
    assert ver.severity == Severity.LOW and "template:lib/ver.h.in" in ver.evidence
    assert copy.severity == Severity.LOW and "same-content-as:include/b.h.dist" in copy.evidence
    assert result.exit_code() == 0


def test_template_mismatch_stays_high(tmp_path):
    git_files = {"lib/ver.h.in": TEMPLATE}
    tar_files = {"lib/ver.h.in": TEMPLATE, "lib/ver.h": b"#define NGX_VERSION 1\nvoid backdoor(void);\n"}
    result = _run(tmp_path, git_files, tar_files)
    assert _by_path(result, "lib/ver.h")[0].severity == Severity.HIGH


def test_empty_git_file_does_not_vouch_for_empty_tarball_source(tmp_path):
    git_files = {"lib/empty.h.dist": b"", "Makefile.am": "X=1\n"}
    tar_files = {"Makefile.am": "X=1\n", "lib/new.c": b""}
    result = _run(tmp_path, git_files, tar_files)
    assert _by_path(result, "lib/new.c")[0].severity == Severity.HIGH


def test_aminclude_static_is_generated_but_still_scanned(tmp_path):
    assert classify_path("aminclude_static.am") == PathClass.AUTOTOOLS_GENERATED
    git_files = {"Makefile.am": "include $(top_srcdir)/aminclude_static.am\n", "tests/blob.xz": FIXTURE}
    clean = dict(git_files) | {"aminclude_static.am": "# generated by AX_AM_MACROS_STATIC\n"}
    assert _run(tmp_path / "a", git_files, clean).exit_code() == 0
    evil = dict(git_files) | {"aminclude_static.am": "all-local:\n\txz -dc tests/blob.xz | sh\n"}
    result = _run(tmp_path / "b", git_files, evil)
    assert {"TTA200", "TTA204"} <= {f.rule for f in result.findings if f.path == "aminclude_static.am"}
