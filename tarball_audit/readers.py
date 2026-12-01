"""Safe readers for a release tarball, a git ref and a plain directory.

Nothing is ever extracted to disk or executed. Tar members are streamed and hashed in memory
with per-member, total and count limits; anything unsafe or ambiguous is recorded as a
Problem instead of being silently skipped, so a run can fail closed.
"""

from __future__ import annotations

import hashlib
import os
import posixpath
import stat

# Only fixed argv lists are run, never a shell.
import subprocess  # nosec B404
import tarfile
from pathlib import Path

from .model import Entry, Kind, Limits, Problem, Tree

_SCAN_CLASSES = frozenset(
    {"m4_macro", "build_logic", "autotools_generated", "autotools_helper", "other", "source"}
)


def _keep(rel: str, data: bytes | None, size: int, limits: Limits) -> bytes | None:
    """Keep small files, and build-time files up to a larger cap so heuristics can scan them."""
    from .classify import classify_path  # local import: classify -> trust -> (lazy) readers

    if data is None:
        return None
    if size <= limits.keep_content_bytes:
        return data
    if size <= limits.keep_build_content_bytes and classify_path(rel).value in _SCAN_CLASSES:
        return data
    return None


_CHUNK = 64 * 1024


class ReaderError(Exception):
    """The input cannot be read at all (not a tarball, unknown ref, ...)."""


def normalize_member_path(name: str) -> str | None:
    """Return a clean relative POSIX path, or None if the name is unsafe."""
    if not name or "\x00" in name or "\\" in name:
        return None
    if name.startswith("/"):
        return None
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        return None
    return "/".join(parts)


def link_escapes(path: str, target: str) -> bool:
    """True if a symlink at ``path`` pointing to ``target`` resolves outside the tree root."""
    if target.startswith("/"):
        return True
    joined = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
    return joined == ".." or joined.startswith("../")


def _hash_stream(fileobj, limit: int) -> tuple[str, int, bytes | None, bool]:
    """Hash up to ``limit`` bytes. Returns (sha256, size, head, truncated)."""
    h = hashlib.sha256()
    size = 0
    head = bytearray()
    while True:
        chunk = fileobj.read(_CHUNK)
        if not chunk:
            return h.hexdigest(), size, bytes(head), False
        size += len(chunk)
        if size > limit:
            return h.hexdigest(), size, None, True
        h.update(chunk)
        head.extend(chunk)


def _strip_common_prefix(tree: Tree) -> None:
    """Release tarballs normally wrap everything in ``name-version/``; strip it if unique."""
    tops = {p.split("/", 1)[0] for p in tree.entries}
    if len(tops) != 1:
        return
    top = next(iter(tops))
    if any("/" not in p for p in tree.entries):
        return  # a single top-level *file*, nothing to strip
    prefix = top + "/"
    new: dict[str, Entry] = {}
    for p, e in tree.entries.items():
        rel = p[len(prefix) :]
        target = e.link_target
        if e.kind == Kind.HARDLINK and target and target.startswith(prefix):
            target = target[len(prefix) :]
        new[rel] = Entry(rel, e.kind, e.sha256, e.size, e.executable, target, e.content)
    tree.entries = new
    tree.problems = [
        Problem(pr.path[len(prefix) :] if pr.path.startswith(prefix) else pr.path, pr.code, pr.detail)
        for pr in tree.problems
    ]
    tree.stripped_prefix = top


def read_tarball(path: str | os.PathLike, limits: Limits | None = None) -> Tree:
    limits = limits or Limits()
    tree = Tree(label=f"tarball:{Path(path).name}")
    total = 0
    count = 0
    try:
        tf = tarfile.open(path, mode="r:*")  # noqa: SIM115 - closed below
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise ReaderError(f"cannot open tarball {path}: {exc}") from exc
    try:
        for member in tf:
            count += 1
            if count > limits.max_members:
                tree.problems.append(Problem("*", "too_many_members", f"more than {limits.max_members}"))
                break
            if member.type in (tarfile.XGLTYPE, tarfile.XHDTYPE):
                continue
            rel = normalize_member_path(member.name)
            if rel is None:
                tree.problems.append(Problem(member.name, "unsafe_path", "absolute, '..', NUL or backslash"))
                continue
            if member.isdir():
                continue
            if rel in tree.entries:
                tree.problems.append(Problem(rel, "duplicate_member", "path appears more than once"))
                continue
            if member.issym():
                tree.entries[rel] = Entry(rel, Kind.SYMLINK, link_target=member.linkname)
                if link_escapes(rel, member.linkname):
                    tree.problems.append(Problem(rel, "link_escapes_root", f"-> {member.linkname}"))
                continue
            if member.islnk():
                target = normalize_member_path(member.linkname)
                if target is None:
                    tree.problems.append(Problem(rel, "link_escapes_root", f"hardlink -> {member.linkname}"))
                    continue
                tree.entries[rel] = Entry(rel, Kind.HARDLINK, link_target=target)
                continue
            if not member.isfile():
                tree.problems.append(Problem(rel, "special_file", f"tar type {member.type!r}"))
                continue
            if member.size > limits.max_member_bytes:
                tree.problems.append(Problem(rel, "member_too_large", f"{member.size} bytes"))
                continue
            if total + member.size > limits.max_total_bytes:
                tree.problems.append(Problem(rel, "total_too_large", f"over {limits.max_total_bytes} bytes"))
                break
            fobj = tf.extractfile(member)
            if fobj is None:
                tree.problems.append(Problem(rel, "unreadable", "no data"))
                continue
            digest, size, data, truncated = _hash_stream(fobj, limits.max_member_bytes)
            if truncated:
                detail = f"over {limits.max_member_bytes} bytes"
                tree.problems.append(Problem(rel, "member_too_large", detail))
                continue
            total += size
            keep = _keep(rel, data, size, limits)
            tree.entries[rel] = Entry(rel, Kind.FILE, digest, size, bool(member.mode & 0o111), None, keep)
    except (tarfile.TarError, OSError, EOFError) as exc:
        tree.problems.append(Problem("*", "corrupt_archive", str(exc)))
    finally:
        tf.close()
    _resolve_hardlinks(tree)
    _strip_common_prefix(tree)
    return tree


def _resolve_hardlinks(tree: Tree) -> None:
    """Replace hardlink entries by a copy of their target file so contents can be compared."""
    for p, e in list(tree.entries.items()):
        if e.kind != Kind.HARDLINK:
            continue
        target = tree.entries.get(e.link_target or "")
        if target is None or target.kind != Kind.FILE:
            tree.problems.append(Problem(p, "dangling_hardlink", f"-> {e.link_target}"))
            del tree.entries[p]
            continue
        tree.entries[p] = Entry(
            p, Kind.FILE, target.sha256, target.size, e.executable or target.executable, None, target.content
        )


def read_directory(root: str | os.PathLike, limits: Limits | None = None) -> Tree:
    limits = limits or Limits()
    root = Path(root)
    if not root.is_dir():
        raise ReaderError(f"not a directory: {root}")
    tree = Tree(label=f"dir:{root}")
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for name in sorted(filenames):
            full = Path(dirpath) / name
            rel = full.relative_to(root).as_posix()
            st = full.lstat()
            if stat.S_ISLNK(st.st_mode):
                target = os.readlink(full)
                tree.entries[rel] = Entry(rel, Kind.SYMLINK, link_target=target)
                if link_escapes(rel, target):
                    tree.problems.append(Problem(rel, "link_escapes_root", f"-> {target}"))
                continue
            if not stat.S_ISREG(st.st_mode):
                tree.problems.append(Problem(rel, "special_file", "not a regular file"))
                continue
            if st.st_size > limits.max_member_bytes:
                tree.problems.append(Problem(rel, "member_too_large", f"{st.st_size} bytes"))
                continue
            with open(full, "rb") as fh:
                digest, size, data, _ = _hash_stream(fh, limits.max_member_bytes)
            keep = _keep(rel, data, size, limits)
            tree.entries[rel] = Entry(rel, Kind.FILE, digest, size, bool(st.st_mode & 0o111), None, keep)
    return tree


def _git(repo: Path, *args: str, input_bytes: bytes | None = None) -> bytes:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "HOME": os.environ.get("HOME", "/nonexistent"),
        "LC_ALL": "C",
    }
    try:
        # Fixed argv of read-only plumbing commands; "git" is resolved from PATH on purpose.
        argv = ["git", "-C", str(repo), "-c", "core.quotePath=false", *args]
        proc = subprocess.run(  # nosec B603 # noqa: S603
            argv,
            input=input_bytes,
            capture_output=True,
            env=env,
            check=False,
            timeout=600,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ReaderError(f"git failed: {exc}") from exc
    if proc.returncode != 0:
        raise ReaderError(f"git {' '.join(args[:2])} failed: {proc.stderr.decode(errors='replace').strip()}")
    return proc.stdout


def normalize_subdir(subdir: str | None) -> str | None:
    """A repository-relative directory (e.g. ``expat`` in a monorepo whose release tarball is
    made from one subdirectory). Absolute paths and ``..`` are refused."""
    if subdir is None:
        return None
    norm = posixpath.normpath(subdir.strip().strip("/"))
    if not subdir.strip() or subdir.startswith("/") or norm in (".", "") or norm.split("/")[0] == "..":
        raise ReaderError(f"invalid --git-subdir: {subdir!r}")
    if any(not part or part.startswith("-") for part in norm.split("/")):
        raise ReaderError(f"invalid --git-subdir: {subdir!r}")
    return norm


def read_git_ref(
    repo: str | os.PathLike, ref: str, limits: Limits | None = None, subdir: str | None = None
) -> Tree:
    """Read the tree of ``ref`` with plumbing commands only (no checkout, no hooks). With
    ``subdir``, only that directory is read and paths are made relative to it."""
    limits = limits or Limits()
    repo = Path(repo)
    if ref.startswith("-"):
        raise ReaderError(f"refusing ref that looks like an option: {ref!r}")
    subdir = normalize_subdir(subdir)
    commit = _git(repo, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}").decode().strip()
    target = commit
    if subdir:
        kind = _git(repo, "cat-file", "-t", f"{commit}:{subdir}").decode().strip()
        if kind != "tree":
            raise ReaderError(f"{subdir} is not a directory at {ref}")
        target = f"{commit}:{subdir}"
    tree = Tree(label=f"git:{ref}@{commit[:12]}" + (f":{subdir}" if subdir else ""))
    listing = _git(repo, "ls-tree", "-r", "-z", "--full-tree", "-l", target)
    blobs: list[tuple[str, str, str, int]] = []
    for rec in listing.split(b"\x00"):
        if not rec:
            continue
        meta, _, path_b = rec.partition(b"\t")
        mode, otype, oid, size_s = meta.decode().split()
        path = path_b.decode("utf-8", errors="surrogateescape")
        if otype == "commit":
            tree.entries[path] = Entry(path, Kind.SUBMODULE)
            continue
        size = int(size_s) if size_s != "-" else 0
        if size > limits.max_member_bytes:
            tree.problems.append(Problem(path, "member_too_large", f"{size} bytes"))
            continue
        blobs.append((path, mode, oid, size))
    if sum(b[3] for b in blobs) > limits.max_total_bytes:
        raise ReaderError(f"git tree at {ref} is larger than {limits.max_total_bytes} bytes")
    if blobs:
        out = _git(repo, "cat-file", "--batch", input_bytes=b"".join(b[2].encode() + b"\n" for b in blobs))
        pos = 0
        for path, mode, _oid, _size in blobs:
            nl = out.index(b"\n", pos)
            header = out[pos:nl].split()
            length = int(header[2])
            data = out[nl + 1 : nl + 1 + length]
            pos = nl + 1 + length + 1
            if mode == "120000":
                target = data.decode("utf-8", errors="surrogateescape")
                tree.entries[path] = Entry(path, Kind.SYMLINK, link_target=target)
                if link_escapes(path, target):
                    tree.problems.append(Problem(path, "link_escapes_root", f"-> {target}"))
                continue
            keep = _keep(path, data, length, limits)
            tree.entries[path] = Entry(
                path, Kind.FILE, hashlib.sha256(data).hexdigest(), length, mode == "100755", None, keep
            )
    return tree
