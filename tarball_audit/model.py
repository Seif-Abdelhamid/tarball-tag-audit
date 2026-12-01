"""Data model shared by the readers, the differ and the classifier."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class Kind(StrEnum):
    FILE = "file"
    SYMLINK = "symlink"
    HARDLINK = "hardlink"
    SUBMODULE = "submodule"


@dataclass(frozen=True)
class Entry:
    """One path in a source tree. ``content`` is kept only for small files (see Limits)."""

    path: str
    kind: Kind
    sha256: str | None = None
    size: int = 0
    executable: bool = False
    link_target: str | None = None
    content: bytes | None = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class Problem:
    """Something the reader could not safely read or decide. Problems make a run inconclusive."""

    path: str
    code: str
    detail: str


@dataclass
class Tree:
    label: str
    entries: dict[str, Entry] = field(default_factory=dict)
    problems: list[Problem] = field(default_factory=list)
    stripped_prefix: str | None = None


@dataclass(frozen=True)
class Limits:
    max_member_bytes: int = 256 * 1024 * 1024
    max_total_bytes: int = 2 * 1024 * 1024 * 1024
    max_members: int = 200_000
    keep_content_bytes: int = 1024 * 1024
    # build-time files (configure, m4, Makefile.in, ...) are kept up to this size for scanning
    keep_build_content_bytes: int = 16 * 1024 * 1024


class Status(StrEnum):
    ONLY_IN_TARBALL = "only_in_tarball"
    ONLY_IN_GIT = "only_in_git"
    DIFFERS = "differs"
    TYPE_CHANGED = "type_changed"
    MODE_CHANGED = "mode_changed"
    IDENTICAL = "identical"


@dataclass(frozen=True)
class Delta:
    path: str
    status: Status
    tarball: Entry | None
    git: Entry | None
    expected_by_gitattributes: str | None = None
