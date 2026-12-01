import tarfile

import pytest
from conftest import BASE_FILES, git, make_tarball

from tarball_audit.model import Kind, Limits
from tarball_audit.readers import (
    ReaderError,
    link_escapes,
    normalize_member_path,
    read_directory,
    read_git_ref,
    read_tarball,
)


@pytest.mark.parametrize(
    "name,expected",
    [
        ("a/b.c", "a/b.c"),
        ("./a//b", "a/b"),
        ("/etc/passwd", None),
        ("a/../../x", None),
        ("..", None),
        ("a\\b", None),
        ("a\x00b", None),
        ("", None),
        ("./", None),
    ],
)
def test_normalize_member_path(name, expected):
    assert normalize_member_path(name) == expected


@pytest.mark.parametrize(
    "path,target,escapes",
    [
        ("a/link", "b", False),
        ("a/link", "../b", False),
        ("a/link", "../../b", True),
        ("link", "/etc/shadow", True),
        ("a/b/link", "../../c", False),
        ("link", "..", True),
    ],
)
def test_link_escapes(path, target, escapes):
    assert link_escapes(path, target) is escapes


@pytest.mark.parametrize("mode", ["w:gz", "w:bz2", "w:xz", "w"])
def test_reads_all_compressions_and_strips_prefix(tmp_path, mode):
    tb = make_tarball(
        tmp_path / "p.tar", {"configure": "#!/bin/sh\n", "src/a.c": "x"}, mode=mode, executable=("configure",)
    )
    tree = read_tarball(tb)
    assert tree.stripped_prefix == "proj-1.0"
    assert set(tree.entries) == {"configure", "src/a.c"}
    assert tree.entries["configure"].executable
    assert tree.entries["src/a.c"].content == b"x"
    assert not tree.problems


def test_no_prefix_strip_when_multiple_tops(tmp_path):
    tb = make_tarball(tmp_path / "p.tgz", {"a/x": "1", "b/y": "2"}, prefix="")
    assert set(read_tarball(tb).entries) == {"a/x", "b/y"}


def test_no_prefix_strip_for_single_top_level_file(tmp_path):
    tb = make_tarball(tmp_path / "p.tgz", {"only": "1"}, prefix="")
    assert set(read_tarball(tb).entries) == {"only"}


def test_unsafe_members_become_problems(tmp_path):
    evil = tarfile.TarInfo("proj-1.0/../../escape.sh")
    evil.size = 2
    link = tarfile.TarInfo("proj-1.0/m4/link.m4")
    link.type = tarfile.SYMTYPE
    link.linkname = "../../../../etc/passwd"
    dev = tarfile.TarInfo("proj-1.0/dev0")
    dev.type = tarfile.CHRTYPE
    dup = tarfile.TarInfo("proj-1.0/src/a.c")
    dup.size = 1
    tb = make_tarball(
        tmp_path / "p.tgz", {"src/a.c": "x"}, extra=[(evil, b"hi"), (link, None), (dev, None), (dup, b"y")]
    )
    tree = read_tarball(tb)
    codes = {(p.code, p.path) for p in tree.problems}
    assert ("unsafe_path", "../../escape.sh") in codes
    assert ("link_escapes_root", "m4/link.m4") in codes
    assert ("special_file", "dev0") in codes
    assert ("duplicate_member", "src/a.c") in codes
    assert tree.entries["src/a.c"].content == b"x"  # first copy kept, never silently replaced


def test_member_size_limit(tmp_path):
    tb = make_tarball(tmp_path / "p.tgz", {"big": "x" * 100, "small": "y"})
    tree = read_tarball(tb, Limits(max_member_bytes=50))
    assert [p.code for p in tree.problems] == ["member_too_large"]
    assert "big" not in tree.entries


def test_total_and_count_limits(tmp_path):
    tb = make_tarball(tmp_path / "p.tgz", {f"f{i}": "x" * 10 for i in range(5)})
    assert any(p.code == "total_too_large" for p in read_tarball(tb, Limits(max_total_bytes=25)).problems)
    assert any(p.code == "too_many_members" for p in read_tarball(tb, Limits(max_members=3)).problems)


def test_content_kept_only_for_small_files(tmp_path):
    files = {"doc/big.txt": "x" * 100, "small": "y", "configure": "z" * 100, "huge.m4": "m" * 300}
    tb = make_tarball(tmp_path / "p.tgz", files)
    tree = read_tarball(tb, Limits(keep_content_bytes=10, keep_build_content_bytes=200))
    assert tree.entries["doc/big.txt"].content is None and tree.entries["doc/big.txt"].sha256
    assert tree.entries["small"].content == b"y"
    # build-time files are kept up to the larger cap so the heuristics can scan them
    assert tree.entries["configure"].content == b"z" * 100
    assert tree.entries["huge.m4"].content is None


def test_hardlinks_resolved_and_dangling_reported(tmp_path):
    hl = tarfile.TarInfo("proj-1.0/copy.c")
    hl.type = tarfile.LNKTYPE
    hl.linkname = "proj-1.0/src/a.c"
    bad = tarfile.TarInfo("proj-1.0/bad")
    bad.type = tarfile.LNKTYPE
    bad.linkname = "proj-1.0/nope"
    tb = make_tarball(tmp_path / "p.tgz", {"src/a.c": "x"}, extra=[(hl, None), (bad, None)])
    tree = read_tarball(tb)
    assert tree.entries["copy.c"].kind == Kind.FILE
    assert tree.entries["copy.c"].sha256 == tree.entries["src/a.c"].sha256
    assert [p.code for p in tree.problems] == ["dangling_hardlink"]


def test_not_a_tarball(tmp_path):
    p = tmp_path / "x.tgz"
    p.write_bytes(b"not a tarball at all")
    with pytest.raises(ReaderError):
        read_tarball(p)


def test_truncated_archive_is_a_problem(tmp_path):
    tb = make_tarball(tmp_path / "p.tar", {"a": "x" * 5000, "b": "y" * 5000}, mode="w")
    data = tb.read_bytes()
    tb.write_bytes(data[:3000])
    tree = read_tarball(tb)
    assert any(p.code in ("corrupt_archive", "unreadable") for p in tree.problems) or "b" not in tree.entries


def test_git_ref_reader(base_repo):
    tree = read_git_ref(base_repo, "v1.0")
    assert set(tree.entries) == set(BASE_FILES)
    assert tree.entries["autogen.sh"].executable
    assert not tree.entries["src/main.c"].executable
    assert tree.entries["tests/files/good-1.bin"].content == BASE_FILES["tests/files/good-1.bin"]
    assert tree.label.startswith("git:v1.0@")


def test_git_symlink_and_submodule(tmp_path):
    from conftest import make_repo

    repo = make_repo(tmp_path / "r", {"a.c": "x"}, symlinks={"lnk": "a.c", "bad": "../../x"})
    sha = git(repo, "rev-parse", "HEAD").strip()
    git(repo, "update-index", "--add", "--cacheinfo", f"160000,{sha},vendor/lib")
    git(repo, "commit", "-q", "-m", "submodule")
    git(repo, "tag", "v2")
    tree = read_git_ref(repo, "v2")
    assert tree.entries["lnk"].kind == Kind.SYMLINK and tree.entries["lnk"].link_target == "a.c"
    assert tree.entries["vendor/lib"].kind == Kind.SUBMODULE
    assert [p.code for p in tree.problems] == ["link_escapes_root"]


def test_git_ref_errors(base_repo):
    with pytest.raises(ReaderError):
        read_git_ref(base_repo, "v9.9")
    with pytest.raises(ReaderError):
        read_git_ref(base_repo, "--upload-pack=evil")


def test_git_size_limits(base_repo):
    tree = read_git_ref(base_repo, "v1.0", Limits(max_member_bytes=20))
    assert any(p.code == "member_too_large" for p in tree.problems)
    with pytest.raises(ReaderError):
        read_git_ref(base_repo, "v1.0", Limits(max_total_bytes=10))


def test_directory_reader(base_repo):
    (base_repo / "lnk").symlink_to("/etc/passwd")
    tree = read_directory(base_repo)
    assert ".git/HEAD" not in tree.entries
    assert "src/main.c" in tree.entries and tree.entries["autogen.sh"].executable
    assert tree.entries["lnk"].kind == Kind.SYMLINK
    assert [p.code for p in tree.problems] == ["link_escapes_root"]
    with pytest.raises(ReaderError):
        read_directory(base_repo / "README.md")


def test_directory_reader_size_limit(base_repo):
    tree = read_directory(base_repo, Limits(max_member_bytes=20))
    assert any(p.code == "member_too_large" for p in tree.problems)
