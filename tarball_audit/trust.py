"""Trusted-hash allowlist: "is this tarball-only file byte-identical to a copy I already trust?"

Autotools tarballs legitimately carry macro files (``m4/*.m4``) and helper scripts
(``config.guess``, ``ltmain.sh``, ...) that ``autoreconf`` copied from the maintainer's
toolchain and that are often not committed to git. The names prove nothing: CVE-2024-3094's
trigger lived in an extra .m4 file in the tarball (GHSA-rxwq-x6h5-x525). So a tarball-only file is
only downgraded when its SHA-256 equals a file from a toolchain the *auditor* trusts, typically
their own distribution's ``/usr/share/aclocal`` and ``/usr/share/automake-*``/``libtool``.
"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
from dataclasses import dataclass, field
from pathlib import Path

TRUSTABLE_SUFFIXES = (".m4", ".sh", ".guess", ".sub", ".rpath")
TRUSTABLE_NAMES = frozenset(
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
    }
)


def _trustable(name: str) -> bool:
    return name in TRUSTABLE_NAMES or name.endswith(TRUSTABLE_SUFFIXES)


@dataclass
class TrustStore:
    hashes: dict[str, str] = field(default_factory=dict)  # sha256 -> origin label

    def origin(self, sha256: str | None) -> str | None:
        return self.hashes.get(sha256) if sha256 else None

    def add_directory(self, root: str | os.PathLike, max_bytes: int = 16 * 1024 * 1024) -> int:
        root = Path(root)
        added = 0
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames.sort()
            for name in sorted(filenames):
                if not _trustable(name):
                    continue
                full = Path(dirpath) / name
                if full.is_symlink() or not full.is_file() or full.stat().st_size > max_bytes:
                    continue
                digest = hashlib.sha256(full.read_bytes()).hexdigest()
                self.hashes.setdefault(digest, f"{root.name}/{full.relative_to(root).as_posix()}")
                added += 1
        return added

    def add_tarball(self, path: str | os.PathLike) -> int:
        """Trust the macros/helpers inside an upstream release tarball the auditor has verified
        (e.g. the gettext or libtool release that a project's m4 files say they come from)."""
        from .readers import read_tarball  # local import: readers is heavier and optional here

        tree = read_tarball(path)
        added = 0
        label = Path(path).name
        for rel, entry in sorted(tree.entries.items()):
            if entry.sha256 and _trustable(posixpath.basename(rel)):
                self.hashes.setdefault(entry.sha256, f"{label}:{rel}")
                added += 1
        return added

    def dump(self, path: str | os.PathLike) -> None:
        Path(path).write_text(
            json.dumps({"version": 1, "sha256": dict(sorted(self.hashes.items()))}, indent=2) + "\n"
        )

    @classmethod
    def load(cls, path: str | os.PathLike) -> TrustStore:
        data = json.loads(Path(path).read_text())
        if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("sha256"), dict):
            raise ValueError(f"{path}: not a tarball-tag-audit trust file (version 1)")
        hashes = {}
        for k, v in data["sha256"].items():
            if not (isinstance(k, str) and len(k) == 64 and all(c in "0123456789abcdef" for c in k)):
                raise ValueError(f"{path}: invalid sha256 key {k!r}")
            hashes[k] = str(v)
        return cls(hashes)
