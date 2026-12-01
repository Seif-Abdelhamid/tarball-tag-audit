"""Glue: read both sides, diff, classify, and decide a verdict that fails closed."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from .classify import Finding, Severity, evaluate, problems_to_findings
from .diff import compare
from .heuristics import scan
from .model import Delta, Problem, Tree
from .trust import TrustStore

_INCONCLUSIVE_CODES = frozenset(
    {
        "too_many_members",
        "member_too_large",
        "total_too_large",
        "corrupt_archive",
        "unreadable",
        "dangling_hardlink",
    }
)


@dataclass
class AuditResult:
    tarball: Tree
    git: Tree
    deltas: list[Delta]
    findings: list[Finding]
    inconclusive: list[Problem] = field(default_factory=list)

    @property
    def status_counts(self) -> dict[str, int]:
        return dict(Counter(d.status.value for d in self.deltas))

    def max_severity(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)

    def exit_code(self, fail_on: Severity = Severity.HIGH) -> int:
        """0 = nothing at/above ``fail_on``; 1 = findings at/above it; 2 = could not decide."""
        if any(f.severity >= fail_on for f in self.findings):
            return 1
        if self.inconclusive:
            return 2
        return 0


def audit(tarball: Tree, git: Tree, trust: TrustStore | None = None) -> AuditResult:
    deltas = compare(tarball, git)
    findings = evaluate(deltas, git, trust)
    findings += scan(deltas, tarball, git, trust)
    findings += problems_to_findings(tarball.problems, "tarball")
    findings += problems_to_findings(git.problems, "git")
    inconclusive = [p for p in tarball.problems + git.problems if p.code in _INCONCLUSIVE_CODES]
    findings.sort(key=lambda f: (-f.severity, f.path, f.rule))
    return AuditResult(tarball, git, deltas, findings, inconclusive)
