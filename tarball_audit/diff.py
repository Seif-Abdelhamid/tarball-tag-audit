"""Per-path differential between a tarball tree and the git tree it claims to come from."""

from __future__ import annotations

from .gitattributes import Attributes
from .model import Delta, Entry, Kind, Status, Tree


def _same_content(a: Entry, b: Entry) -> bool:
    if a.kind != b.kind:
        return False
    if a.kind == Kind.SYMLINK:
        return a.link_target == b.link_target
    return a.sha256 == b.sha256


def compare(tarball: Tree, git: Tree, attributes: Attributes | None = None) -> list[Delta]:
    attributes = attributes or Attributes.from_tree(git)
    deltas: list[Delta] = []
    submodules = [p for p, e in git.entries.items() if e.kind == Kind.SUBMODULE]
    for path in sorted(set(tarball.entries) | set(git.entries)):
        t = tarball.entries.get(path)
        g = git.entries.get(path)
        if g is not None and g.kind == Kind.SUBMODULE:
            continue  # handled by the classifier: contents live in another repository
        if t is None and g is not None:
            why = "export-ignore" if attributes.get(path, "export-ignore") else None
            deltas.append(Delta(path, Status.ONLY_IN_GIT, None, g, why))
            continue
        if t is None:  # pragma: no cover - the union of keys guarantees one side exists
            continue
        if g is None:
            sub = next((s for s in submodules if path.startswith(s + "/")), None)
            why = f"submodule:{sub}" if sub else None
            deltas.append(Delta(path, Status.ONLY_IN_TARBALL, t, None, why))
            continue
        if t.kind != g.kind:
            deltas.append(Delta(path, Status.TYPE_CHANGED, t, g))
        elif not _same_content(t, g):
            why = "export-subst" if attributes.get(path, "export-subst") else None
            deltas.append(Delta(path, Status.DIFFERS, t, g, why))
        elif t.kind == Kind.FILE and t.executable != g.executable:
            deltas.append(Delta(path, Status.MODE_CHANGED, t, g))
        else:
            deltas.append(Delta(path, Status.IDENTICAL, t, g))
    return deltas
