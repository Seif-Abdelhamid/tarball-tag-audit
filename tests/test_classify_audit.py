import hashlib
import json

import pytest
from conftest import BASE_FILES, make_repo, make_tarball

from tarball_audit.audit import audit
from tarball_audit.classify import PathClass, Severity, classify_path
from tarball_audit.model import Limits
from tarball_audit.readers import read_git_ref, read_tarball
from tarball_audit.trust import TrustStore

M4_LIBTOOL = "# libtool.m4 - pretend upstream copy\nAC_DEFUN([LT_INIT],[])\n"
M4_TAMPERED = M4_LIBTOOL + "dnl extra line nobody reviewed\n"


@pytest.mark.parametrize(
    "path,cls",
    [
        ("m4/build-to-host.m4", PathClass.M4_MACRO),
        ("m4/libtool.m4", PathClass.M4_MACRO),
        ("acinclude.m4", PathClass.BUILD_LOGIC),
        ("aclocal.m4", PathClass.AUTOTOOLS_GENERATED),
        ("configure", PathClass.AUTOTOOLS_GENERATED),
        ("src/Makefile.in", PathClass.AUTOTOOLS_GENERATED),
        ("config.h.in", PathClass.AUTOTOOLS_GENERATED),
        ("configure.ac", PathClass.BUILD_LOGIC),
        ("src/liblzma/Makefile.am", PathClass.BUILD_LOGIC),
        ("CMakeLists.txt", PathClass.BUILD_LOGIC),
        ("cmake/tuklib.cmake", PathClass.BUILD_LOGIC),
        ("meson.build", PathClass.BUILD_LOGIC),
        ("build-aux/config.guess", PathClass.AUTOTOOLS_HELPER),
        ("build-aux/ltmain.sh", PathClass.AUTOTOOLS_HELPER),
        ("tests/files/bad-3-corrupt_lzma2.xz", PathClass.TEST_FIXTURE),
        ("tests/files/good-large_compressed.lzma", PathClass.TEST_FIXTURE),
        ("tests/test_files.sh", PathClass.SOURCE),
        ("src/liblzma/check/crc64_fast.c", PathClass.SOURCE),
        ("po/de.po", PathClass.DOCS_L10N),
        ("po/de.gmo", PathClass.DOCS_L10N),
        ("doc/man/xz.1", PathClass.DOCS_L10N),
        ("ChangeLog", PathClass.DOCS_L10N),
        ("windows/xz.rc", PathClass.OTHER),
    ],
)
def test_classify_path(path, cls):
    assert classify_path(path) is cls


def _dist_files(**overrides):
    files = dict(BASE_FILES)
    files.update(
        {
            "configure": "#!/bin/sh\n# generated\n",
            "Makefile.in": "# generated\n",
            "aclocal.m4": "# generated\n",
            "build-aux/install-sh": "#!/bin/sh\n",
            "m4/libtool.m4": M4_LIBTOOL,
            "src/parse.c": "/* bison output */\n",
            "po/de.gmo": b"\xde\x12\x04\x95",
        }
    )
    files.update(overrides)
    return {k: v for k, v in files.items() if v is not None}


def _run(tmp_path, base_repo, files, trust=None, limits=None):
    tb = make_tarball(tmp_path / "proj-1.0.tar.gz", files, executable=("configure", "autogen.sh"))
    return audit(read_tarball(tb, limits), read_git_ref(base_repo, "v1.0"), trust)


def _by_path(result):
    return {f.path: f for f in result.findings}


def test_clean_dist_tarball_has_nothing_above_medium(tmp_path, base_repo):
    result = _run(tmp_path, base_repo, _dist_files())
    f = _by_path(result)
    assert f["configure"].rule == "TTA109" and f["configure"].severity == Severity.LOW
    assert f["src/parse.c"].severity == Severity.LOW and "parse.y" in f["src/parse.c"].message
    assert f["po/de.gmo"].severity == Severity.INFO
    # an untrusted tarball-only m4 file is never silently accepted
    assert f["m4/libtool.m4"].rule == "TTA103" and f["m4/libtool.m4"].severity == Severity.MEDIUM
    assert result.exit_code() == 0
    assert result.exit_code(Severity.MEDIUM) == 1


def test_trusted_toolchain_copy_downgrades_m4(tmp_path, base_repo):
    toolchain = tmp_path / "aclocal"
    toolchain.mkdir()
    (toolchain / "libtool.m4").write_text(M4_LIBTOOL)
    (toolchain / "install-sh").write_text("#!/bin/sh\n")
    trust = TrustStore()
    assert trust.add_directory(toolchain) == 2
    result = _run(tmp_path, base_repo, _dist_files(), trust=trust)
    f = _by_path(result)
    assert f["m4/libtool.m4"].severity == Severity.INFO
    assert "trusted:aclocal/libtool.m4" in f["m4/libtool.m4"].evidence
    assert f["build-aux/install-sh"].severity == Severity.INFO
    assert result.exit_code(Severity.MEDIUM) == 0


def test_xz_shaped_tamper_is_not_trusted_by_name(tmp_path, base_repo):
    """A familiar macro *name* with content that matches no trusted copy stays flagged."""
    toolchain = tmp_path / "aclocal"
    toolchain.mkdir()
    (toolchain / "libtool.m4").write_text(M4_LIBTOOL)
    trust = TrustStore()
    trust.add_directory(toolchain)
    result = _run(tmp_path, base_repo, _dist_files(**{"m4/libtool.m4": M4_TAMPERED}), trust=trust)
    f = _by_path(result)["m4/libtool.m4"]
    assert f.severity == Severity.MEDIUM and not any(e.startswith("trusted:") for e in f.evidence)


def test_tampered_tracked_files_are_high(tmp_path, base_repo):
    files = _dist_files(
        **{
            "configure.ac": BASE_FILES["configure.ac"] + "m4_include([m4/x.m4])\n",
            "tests/files/good-1.bin": b"\x00\x01\x02fixture-but-different",
            "src/main.c": "int main(void) { return 1; }\n",
            "src/extra.c": "void hook(void) {}\n",
            "CMakeLists.txt": "project(p)\n",
        }
    )
    result = _run(tmp_path, base_repo, files)
    f = _by_path(result)
    assert f["configure.ac"].rule == "TTA102" and f["configure.ac"].severity == Severity.HIGH
    assert f["tests/files/good-1.bin"].rule == "TTA108"
    assert f["src/main.c"].rule == "TTA106"
    assert f["src/extra.c"].rule == "TTA105"
    assert f["CMakeLists.txt"].rule == "TTA101"
    assert result.exit_code() == 1
    assert result.findings[0].severity == Severity.HIGH  # sorted most severe first
    ev = f["configure.ac"].evidence
    assert any(e.startswith("tarball-sha256:") for e in ev) and any(e.startswith("git-sha256:") for e in ev)


def test_missing_and_mode_changes(tmp_path, base_repo):
    files = _dist_files(**{"src/main.c": None})
    tb = make_tarball(tmp_path / "t.tgz", files, executable=("configure", "README.md"))
    result = audit(read_tarball(tb), read_git_ref(base_repo, "v1.0"))
    f = _by_path(result)
    assert f["src/main.c"].rule == "TTA120" and f["src/main.c"].severity == Severity.LOW
    assert f["README.md"].rule == "TTA122" and f["README.md"].severity == Severity.MEDIUM
    assert f["autogen.sh"].rule == "TTA122" and f["autogen.sh"].severity == Severity.INFO


def test_archive_structure_problems_are_findings(tmp_path, base_repo):
    import tarfile

    link = tarfile.TarInfo("proj-1.0/m4/x.m4")
    link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
    tb = make_tarball(tmp_path / "t.tgz", _dist_files(), extra=[(link, None)])
    result = audit(read_tarball(tb), read_git_ref(base_repo, "v1.0"))
    rules = {f.rule for f in result.findings}
    assert "TTA131" in rules and "TTA123" in rules
    assert result.exit_code() == 1


def test_limits_make_run_inconclusive_not_clean(tmp_path, base_repo):
    files = _dist_files(**{"src/huge.dat": "x" * 5000})
    result = _run(tmp_path, base_repo, files, limits=Limits(max_member_bytes=4096))
    assert result.inconclusive and result.inconclusive[0].code == "member_too_large"
    assert result.exit_code() == 2


def test_type_change_export_subst_and_submodule(tmp_path):
    from conftest import git

    repo = make_repo(
        tmp_path / "r",
        {".gitattributes": "version.txt export-subst\n", "version.txt": "$Format:%H$", "data": "x"},
    )
    sha = git(repo, "rev-parse", "HEAD").strip()
    git(repo, "update-index", "--add", "--cacheinfo", f"160000,{sha},vendor/lib")
    git(repo, "commit", "-q", "-m", "sub")
    git(repo, "tag", "v2")
    import tarfile

    d = tarfile.TarInfo("p/data")
    d.type, d.linkname = tarfile.SYMTYPE, "version.txt"
    tb = make_tarball(
        tmp_path / "t.tgz",
        {
            ".gitattributes": "version.txt export-subst\n",
            "version.txt": "deadbeef",
            "vendor/lib/x.c": "int x;",
        },
        prefix="p/",
        extra=[(d, None)],
    )
    result = audit(read_tarball(tb), read_git_ref(repo, "v2"))
    f = _by_path(result)
    assert f["data"].rule == "TTA121"
    assert f["version.txt"].rule == "TTA124" and f["version.txt"].severity == Severity.INFO
    assert f["vendor/lib/x.c"].rule == "TTA125" and f["vendor/lib/x.c"].severity == Severity.MEDIUM
    assert result.status_counts["type_changed"] == 1


def test_trust_store_roundtrip_and_validation(tmp_path):
    t = TrustStore({hashlib.sha256(b"a").hexdigest(): "aclocal/a.m4"})
    p = tmp_path / "trust.json"
    t.dump(p)
    assert TrustStore.load(p).hashes == t.hashes
    p.write_text(json.dumps({"version": 1, "sha256": {"nothex": "x"}}))
    with pytest.raises(ValueError):
        TrustStore.load(p)
    p.write_text(json.dumps({"version": 2, "sha256": {}}))
    with pytest.raises(ValueError):
        TrustStore.load(p)


def test_trust_store_skips_untrustable_and_symlinks(tmp_path):
    d = tmp_path / "tc"
    d.mkdir()
    (d / "notes.txt").write_text("x")
    (d / "a.m4").write_text("x")
    (d / "link.m4").symlink_to(d / "a.m4")
    assert TrustStore().add_directory(d) == 1


def test_severity_parse_and_finding_dict(tmp_path, base_repo):
    assert Severity.parse("high") is Severity.HIGH
    result = _run(tmp_path, base_repo, _dist_files())
    d = result.findings[0].as_dict()
    assert set(d) == {"rule", "severity", "path", "status", "path_class", "message", "evidence"}
    assert result.max_severity() == Severity.MEDIUM


@pytest.mark.parametrize(
    "content,claim",
    [
        (b"# gettext.m4 serial 78 (gettext-0.22.4)\ndnl ...", "gettext.m4 serial 78 (gettext-0.22.4)"),
        (b"# libtool.m4 - Configure libtool\n# serial 61 LT_INIT\n", "serial 61 LT_INIT"),
        (b"#!/bin/sh\nscriptversion=2018-03-07.03; # UTC\n", "scriptversion=2018-03-07.03; # UTC"),
        (b"# serial 3 \x1b[31mred\n", "serial 3 ?[31mred"),
        (b"no version here", None),
        (None, None),
    ],
)
def test_declared_origin(content, claim):
    from tarball_audit.classify import declared_origin

    assert declared_origin(content) == claim


def test_gettext_po_template_is_a_helper():
    assert classify_path("po/Makefile.in.in") is PathClass.AUTOTOOLS_HELPER
    assert classify_path("po/Rules-quot") is PathClass.AUTOTOOLS_HELPER


def test_trust_from_upstream_tarball(tmp_path, base_repo):
    upstream = make_tarball(
        tmp_path / "libtool-2.4.7.tar.gz",
        {"m4/libtool.m4": M4_LIBTOOL, "README": "x", "build-aux/ltmain.sh": "#!/bin/sh\n"},
        prefix="libtool-2.4.7/",
    )
    trust = TrustStore()
    assert trust.add_tarball(upstream) == 2
    f = _by_path(_run(tmp_path, base_repo, _dist_files(), trust=trust))["m4/libtool.m4"]
    assert f.severity == Severity.INFO
    assert "trusted:libtool-2.4.7.tar.gz:m4/libtool.m4" in f.evidence
