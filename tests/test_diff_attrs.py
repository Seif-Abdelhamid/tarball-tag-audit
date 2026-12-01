from conftest import make_repo, make_tarball

from tarball_audit.diff import compare
from tarball_audit.gitattributes import Attributes, parse
from tarball_audit.model import Status
from tarball_audit.readers import read_git_ref, read_tarball


def _attrs(text, base=""):
    return Attributes(parse(text, base))


def test_gitattributes_patterns():
    a = _attrs(
        "*.yml export-ignore\n/ci/** export-ignore\ndocs/ export-ignore\n"
        "version.h export-subst\n# comment\nkeep.yml -export-ignore\nfoo text\n"
    )
    assert a.get(".travis.yml", "export-ignore")
    assert a.get("sub/x.yml", "export-ignore")
    assert not a.get("sub/keep.yml", "export-ignore")
    assert a.get("ci/run/x.sh", "export-ignore")
    assert not a.get("src/ci/x.sh", "export-ignore")
    assert a.get("docs/a/b.md", "export-ignore") and a.get("x/docs/b.md", "export-ignore")
    assert a.get("src/version.h", "export-subst")
    assert not a.get("src/main.c", "export-ignore")


def test_anchored_directory_pattern_and_nested_file():
    a = Attributes(parse("/build/ export-ignore\n") + parse("*.dat export-ignore\n", "tests"))
    assert a.get("build/x", "export-ignore") and not a.get("src/build/x", "export-ignore")
    assert a.get("tests/a/b.dat", "export-ignore") and not a.get("b.dat", "export-ignore")


def test_from_tree_reads_gitattributes(tmp_path):
    repo = make_repo(
        tmp_path / "r",
        {
            ".gitattributes": "*.yml export-ignore\n",
            "sub/.gitattributes": "v.txt export-subst\n",
            "ci.yml": "x",
            "sub/v.txt": "$Format:%H$",
        },
    )
    a = Attributes.from_tree(read_git_ref(repo, "v1.0"))
    assert a.get("ci.yml", "export-ignore") and a.get("sub/v.txt", "export-subst")


def test_compare_statuses(tmp_path):
    repo = make_repo(
        tmp_path / "r",
        {
            ".gitattributes": "ci.yml export-ignore\nv.txt export-subst\n",
            "same.c": "s",
            "changed.c": "old",
            "ci.yml": "x",
            "gone.c": "g",
            "v.txt": "$Format:%H$",
            "run.sh": "#!/bin/sh\n",
        },
        symlinks={"lnk": "same.c"},
    )
    tb = make_tarball(
        tmp_path / "t.tgz",
        {
            ".gitattributes": "ci.yml export-ignore\nv.txt export-subst\n",
            "same.c": "s",
            "changed.c": "new",
            "v.txt": "abc123",
            "run.sh": "#!/bin/sh\n",
            "extra.m4": "dnl",
            "lnk": "plain",
        },
        executable=("run.sh",),
    )
    deltas = {d.path: d for d in compare(read_tarball(tb), read_git_ref(repo, "v1.0"))}
    assert deltas["same.c"].status == Status.IDENTICAL
    assert deltas["changed.c"].status == Status.DIFFERS
    assert deltas["ci.yml"].status == Status.ONLY_IN_GIT and deltas["ci.yml"].expected_by_gitattributes
    assert deltas["gone.c"].status == Status.ONLY_IN_GIT and not deltas["gone.c"].expected_by_gitattributes
    assert deltas["v.txt"].expected_by_gitattributes == "export-subst"
    assert deltas["run.sh"].status == Status.MODE_CHANGED
    assert deltas["extra.m4"].status == Status.ONLY_IN_TARBALL
    assert deltas["lnk"].status == Status.TYPE_CHANGED


def test_symlink_targets_compared(tmp_path):
    import tarfile

    repo = make_repo(tmp_path / "r", {"a": "x", "b": "y"}, symlinks={"l1": "a", "l2": "a"})
    i1 = tarfile.TarInfo("p/l1")
    i1.type, i1.linkname = tarfile.SYMTYPE, "a"
    i2 = tarfile.TarInfo("p/l2")
    i2.type, i2.linkname = tarfile.SYMTYPE, "b"
    tb = make_tarball(tmp_path / "t.tgz", {"a": "x", "b": "y"}, prefix="p/", extra=[(i1, None), (i2, None)])
    deltas = {d.path: d.status for d in compare(read_tarball(tb), read_git_ref(repo, "v1.0"))}
    assert deltas["l1"] == Status.IDENTICAL and deltas["l2"] == Status.DIFFERS
