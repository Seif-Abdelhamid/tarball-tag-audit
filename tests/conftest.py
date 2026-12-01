import io
import subprocess
import tarfile
from pathlib import Path

import pytest

GIT_ENV = {
    "GIT_AUTHOR_NAME": "Test",
    "GIT_AUTHOR_EMAIL": "test@example.invalid",
    "GIT_COMMITTER_NAME": "Test",
    "GIT_COMMITTER_EMAIL": "test@example.invalid",
    "GIT_CONFIG_NOSYSTEM": "1",
    "HOME": "/nonexistent",
    "PATH": "/usr/bin:/bin",
}


def git(repo: Path, *args: str, input_bytes: bytes | None = None) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, env=GIT_ENV, input=input_bytes
    ).stdout.decode()


def make_repo(
    root: Path,
    files: dict[str, bytes | str],
    tag: str = "v1.0",
    executable: tuple[str, ...] = (),
    symlinks: dict[str, str] | None = None,
) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    git(root, "init", "-q", "-b", "main")
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data.encode() if isinstance(data, str) else data)
        if rel in executable:
            p.chmod(0o755)
    for rel, target in (symlinks or {}).items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.symlink_to(target)
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "release")
    git(root, "tag", tag)
    return root


def make_tarball(
    path: Path,
    files: dict[str, bytes | str],
    prefix: str = "proj-1.0/",
    mode: str = "w:gz",
    executable: tuple[str, ...] = (),
    extra: list[tuple[tarfile.TarInfo, bytes | None]] | None = None,
) -> Path:
    with tarfile.open(path, mode) as tf:
        for rel, data in files.items():
            raw = data.encode() if isinstance(data, str) else data
            info = tarfile.TarInfo(prefix + rel)
            info.size = len(raw)
            info.mode = 0o755 if rel in executable else 0o644
            tf.addfile(info, io.BytesIO(raw))
        for info, raw in extra or []:
            tf.addfile(info, io.BytesIO(raw) if raw is not None else None)
    return path


BASE_FILES = {
    "configure.ac": "AC_INIT([proj],[1.0])\nAM_INIT_AUTOMAKE\nAC_OUTPUT\n",
    "Makefile.am": "SUBDIRS = src tests\n",
    "src/main.c": "int main(void) { return 0; }\n",
    "src/parse.y": "%%\n",
    "tests/files/good-1.bin": b"\x00\x01\x02fixture",
    "README.md": "# proj\n",
    "autogen.sh": "#!/bin/sh\nautoreconf -fi\n",
}


@pytest.fixture
def base_repo(tmp_path):
    return make_repo(tmp_path / "repo", BASE_FILES, executable=("autogen.sh",))
