"""Minimal .gitattributes support for the two attributes that change release archives.

``export-ignore`` drops a path from ``git archive`` output and ``export-subst`` expands
``$Format:...$`` placeholders, so both explain an expected difference between a tag and a
tarball made with ``git archive``. Only those two attributes are interpreted; macros and
``-attr``/``!attr`` unsetting follow git's "last matching line wins" rule.
"""

from __future__ import annotations

import fnmatch
import posixpath
from dataclasses import dataclass

from .model import Tree

ATTRS = ("export-ignore", "export-subst")


@dataclass(frozen=True)
class _Rule:
    base: str  # directory of the .gitattributes file ("" for the root)
    pattern: str
    attrs: dict[str, bool]


def _matches(rule: _Rule, path: str) -> bool:
    if rule.base:
        if not path.startswith(rule.base + "/"):
            return False
        rel = path[len(rule.base) + 1 :]
    else:
        rel = path
    pat = rule.pattern
    if pat.endswith("/"):
        # directory pattern: matches anything below a directory of that name
        pat = pat.rstrip("/")
        parts = rel.split("/")[:-1]
        if "/" in pat:
            pat = pat.lstrip("/")
            return any(fnmatch.fnmatchcase("/".join(parts[: i + 1]), pat) for i in range(len(parts)))
        return any(fnmatch.fnmatchcase(p, pat) for p in parts)
    if "/" in pat.strip("/"):
        pat = pat.lstrip("/")
        if pat.endswith("/**"):
            return rel.startswith(pat[:-3] + "/")
        return fnmatch.fnmatchcase(rel, pat)
    pat = pat.lstrip("/")
    return fnmatch.fnmatchcase(posixpath.basename(rel), pat)


def parse(text: str, base: str = "") -> list[_Rule]:
    rules = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        pattern, specs = fields[0], fields[1:]
        attrs: dict[str, bool] = {}
        for spec in specs:
            name = spec.lstrip("-!")
            if name in ATTRS:
                attrs[name] = not spec.startswith(("-", "!"))
        if attrs:
            rules.append(_Rule(base, pattern, attrs))
    return rules


class Attributes:
    def __init__(self, rules: list[_Rule]):
        self.rules = rules

    @classmethod
    def from_tree(cls, tree: Tree) -> Attributes:
        rules: list[_Rule] = []
        files = sorted(
            (p for p in tree.entries if posixpath.basename(p) == ".gitattributes"), key=lambda p: p.count("/")
        )
        for p in files:
            entry = tree.entries[p]
            if entry.content is None:
                continue
            rules.extend(parse(entry.content.decode("utf-8", errors="replace"), posixpath.dirname(p)))
        return cls(rules)

    def get(self, path: str, attr: str) -> bool:
        value = False
        for rule in self.rules:
            if attr in rule.attrs and _matches(rule, path):
                value = rule.attrs[attr]
        return value
