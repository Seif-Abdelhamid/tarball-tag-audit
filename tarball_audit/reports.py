"""Text, Markdown, JSON and SARIF reports.

Everything that comes from the tarball (paths, link targets, snippets) is attacker-controlled. Text
and Markdown output neutralise control characters and Markdown/HTML syntax so a crafted file name
cannot inject terminal escapes, fake table rows or links; JSON relies on ``json.dumps`` escaping
(ASCII-only output), and SARIF URIs are percent-encoded.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from urllib.parse import quote

from . import __version__
from .audit import AuditResult
from .classify import Finding, Severity
from .heuristics import neutralize

TOOL = "tarball-tag-audit"
INFO_URI = "https://github.com/Seif-Abdelhamid/tarball-tag-audit"

RULE_TITLES = {
    "TTA101": "Build logic only in tarball",
    "TTA102": "Build logic differs from tag",
    "TTA103": "m4 macro only in tarball",
    "TTA104": "m4 macro differs from tag",
    "TTA105": "Source file only in tarball",
    "TTA106": "Source file differs from tag",
    "TTA107": "Test fixture only in tarball",
    "TTA108": "Test fixture differs from tag",
    "TTA109": "Generated autotools file only in tarball",
    "TTA110": "Committed generated file differs",
    "TTA111": "Autotools helper only in tarball",
    "TTA112": "Autotools helper differs from tag",
    "TTA113": "Docs/translation only in tarball",
    "TTA114": "Docs/translation differs from tag",
    "TTA115": "Other file only in tarball",
    "TTA116": "Other file differs from tag",
    "TTA120": "Tracked file missing from tarball",
    "TTA121": "File type changed",
    "TTA122": "Executable bit changed",
    "TTA123": "Symlink only in or changed in tarball",
    "TTA124": "export-subst difference",
    "TTA125": "Path inside a submodule",
    "TTA130": "Unsafe archive path",
    "TTA131": "Link escapes archive root",
    "TTA132": "Duplicate archive member",
    "TTA133": "Special file in archive",
    "TTA200": "Unreviewed build code references a binary test fixture",
    "TTA201": "Unreviewed build code references a test fixture",
    "TTA202": "tr byte-substitution cipher",
    "TTA203": "Byte-level slicing",
    "TTA204": "Decoded data executed by a shell or eval",
    "TTA205": "Fixture directory plus byte transform",
    "TTA209": "Build-time file too large to scan",
}

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "2.0",
    Severity.INFO: "0.0",
}
_MD_SPECIAL = re.compile(r"([\\`*_\[\]|~])")


@dataclass
class ReportContext:
    tarball_path: str
    tarball_sha256: str
    fail_on: Severity = Severity.HIGH
    trust_sources: list[str] = field(default_factory=list)


def verdict(result: AuditResult, fail_on: Severity) -> str:
    return {0: "pass", 1: "fail", 2: "inconclusive"}[result.exit_code(fail_on)]


def md_escape(text: str, limit: int = 200) -> str:
    text = neutralize(text, limit)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return _MD_SPECIAL.sub(r"\\\1", text)


def _visible(result: AuditResult, min_sev: Severity) -> list[Finding]:
    return [f for f in result.findings if f.severity >= min_sev]


def _severity_counts(result: AuditResult) -> dict[str, int]:
    counts = {s.name.lower(): 0 for s in sorted(Severity, reverse=True)}
    for f in result.findings:
        counts[f.severity.name.lower()] += 1
    return counts


def _line_of(f: Finding) -> int | None:
    for e in f.evidence:
        if e.startswith("line:") and e[5:].isdigit():
            return int(e[5:])
    return None


def render_text(result: AuditResult, ctx: ReportContext, min_sev: Severity = Severity.LOW) -> str:
    v = verdict(result, ctx.fail_on)
    lines = [
        f"{TOOL} {__version__}: {v.upper()} (fail-on {ctx.fail_on.name.lower()})",
        f"tarball: {neutralize(ctx.tarball_path)} sha256={ctx.tarball_sha256}",
        f"git:     {neutralize(result.git.label)}",
        "severity: " + ", ".join(f"{k}={n}" for k, n in _severity_counts(result).items()),
        "",
    ]
    for f in _visible(result, min_sev):
        lines.append(f"[{f.severity.name:<8}] {f.rule} {neutralize(f.path)}: {neutralize(f.message, 240)}")
        for e in f.evidence:
            if not e.startswith(("tarball-sha256:", "git-sha256:")):
                lines.append(f"           {neutralize(e, 200)}")
    for p in result.inconclusive:
        lines.append(f"[UNDECIDED] {neutralize(p.path)}: {p.code} ({neutralize(p.detail)})")
    hidden = len(result.findings) - len(_visible(result, min_sev))
    if hidden:
        lines.append(f"({hidden} findings below {min_sev.name.lower()} not shown)")
    return "\n".join(lines) + "\n"


def render_markdown(result: AuditResult, ctx: ReportContext, min_sev: Severity = Severity.LOW) -> str:
    v = verdict(result, ctx.fail_on)
    out = [
        f"# {TOOL} report: **{v.upper()}**",
        "",
        f"- Tarball: {md_escape(ctx.tarball_path)} (SHA-256 `{ctx.tarball_sha256}`)",
        f"- Compared with: {md_escape(result.git.label)}",
        f"- Fail threshold: {ctx.fail_on.name.lower()}; tool version {__version__}",
    ]
    if ctx.trust_sources:
        out.append("- Trusted copies from: " + ", ".join(md_escape(s) for s in ctx.trust_sources))
    out += [
        "",
        "| Severity | Count |",
        "|---|---|",
        *[f"| {k} | {n} |" for k, n in _severity_counts(result).items()],
        "",
        "Path status: " + ", ".join(f"{md_escape(k)}={n}" for k, n in sorted(result.status_counts.items())),
        "",
    ]
    if result.inconclusive:
        out += ["## Could not decide", ""]
        out += [f"- {md_escape(p.path)}: {p.code} ({md_escape(p.detail)})" for p in result.inconclusive]
        out.append("")
    vis = _visible(result, min_sev)
    out += ["## Findings", ""]
    if not vis:
        out.append(f"No findings at or above {min_sev.name.lower()}.")
    else:
        out += ["| Severity | Rule | Path | Finding | Evidence |", "|---|---|---|---|---|"]
        for f in vis:
            ev = "<br>".join(
                md_escape(e, 160) for e in f.evidence if not e.startswith(("tarball-sha256:", "git-sha256:"))
            )
            out.append(
                f"| {f.severity.name} | {f.rule} | {md_escape(f.path)} | {md_escape(f.message, 300)} | {ev} |"
            )
    hidden = len(result.findings) - len(vis)
    if hidden:
        out += ["", f"{hidden} findings below {min_sev.name.lower()} are omitted; use JSON for all."]
    return "\n".join(out) + "\n"


def to_dict(result: AuditResult, ctx: ReportContext) -> dict:
    return {
        "tool": {"name": TOOL, "version": __version__},
        "verdict": verdict(result, ctx.fail_on),
        "exit_code": result.exit_code(ctx.fail_on),
        "fail_on": ctx.fail_on.name.lower(),
        "inputs": {
            "tarball": {
                "path": ctx.tarball_path,
                "sha256": ctx.tarball_sha256,
                "stripped_prefix": result.tarball.stripped_prefix,
            },
            "git": {"label": result.git.label},
            "trust_sources": ctx.trust_sources,
        },
        "status_counts": result.status_counts,
        "severity_counts": _severity_counts(result),
        "findings": [f.as_dict() for f in result.findings],
        "inconclusive": [{"path": p.path, "code": p.code, "detail": p.detail} for p in result.inconclusive],
    }


def render_json(result: AuditResult, ctx: ReportContext) -> str:
    return json.dumps(to_dict(result, ctx), indent=2, ensure_ascii=True) + "\n"


def render_sarif(result: AuditResult, ctx: ReportContext) -> str:
    used = sorted({f.rule for f in result.findings})
    worst = {r: max(f.severity for f in result.findings if f.rule == r) for r in used}
    rules = [
        {
            "id": r,
            "name": RULE_TITLES.get(r, r),
            "shortDescription": {"text": RULE_TITLES.get(r, r)},
            "helpUri": INFO_URI + "/blob/main/docs/RULES.md",
            "defaultConfiguration": {"level": _SARIF_LEVEL[worst[r]]},
            "properties": {"security-severity": _SECURITY_SEVERITY[worst[r]], "tags": ["supply-chain"]},
        }
        for r in used
    ]
    index = {r: i for i, r in enumerate(used)}
    results = []
    for f in result.findings:
        res: dict = {
            "ruleId": f.rule,
            "ruleIndex": index[f.rule],
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.message} [{f.severity.name.lower()}]"},
            "properties": {
                "severity": f.severity.name.lower(),
                "status": f.status,
                "pathClass": f.path_class,
                "evidence": list(f.evidence),
            },
        }
        if f.path and f.path != "*":
            loc: dict = {"artifactLocation": {"uri": quote(f.path), "uriBaseId": "TARBALLROOT"}}
            line = _line_of(f)
            if line:
                loc["region"] = {"startLine": line}
            res["locations"] = [{"physicalLocation": loc}]
        results.append(res)
    notifications = [
        {"level": "error", "message": {"text": f"inconclusive: {p.code} at {p.path} ({p.detail})"}}
        for p in result.inconclusive
    ]
    run = {
        "tool": {
            "driver": {"name": TOOL, "version": __version__, "informationUri": INFO_URI, "rules": rules}
        },
        "originalUriBaseIds": {"TARBALLROOT": {"description": {"text": f"root of {ctx.tarball_path}"}}},
        "results": results,
        "invocations": [
            {
                "executionSuccessful": not result.inconclusive,
                "toolExecutionNotifications": notifications,
            }
        ],
        "properties": {"tarballSha256": ctx.tarball_sha256, "git": result.git.label},
    }
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }
    return json.dumps(doc, indent=2, ensure_ascii=True) + "\n"
