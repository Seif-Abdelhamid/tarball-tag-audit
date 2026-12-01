import json

import pytest
from conftest import BASE_FILES, make_repo, make_tarball
from test_heuristics import FIXTURE, TRIGGER_M4, XZ_LIKE_FIXTURE

from tarball_audit.cli import main
from tarball_audit.reports import RULE_TITLES, md_escape


@pytest.fixture
def lab(tmp_path):
    files = {**BASE_FILES, FIXTURE: XZ_LIKE_FIXTURE}
    repo = make_repo(tmp_path / "repo", files)
    dist = {**files, "configure": "#!/bin/sh\n", "Makefile.in": "# generated\n", "m4/libtool.m4": "dnl lt\n"}
    clean = make_tarball(tmp_path / "clean.tar.gz", dist)
    bad = make_tarball(tmp_path / "bad.tar.gz", {**dist, "m4/build-host.m4": TRIGGER_M4})
    return repo, clean, bad


def test_exit_codes(lab, capsys):
    repo, clean, bad = lab
    assert main(["audit", str(clean), "--git", str(repo), "--ref", "v1.0"]) == 0
    assert "PASS" in capsys.readouterr().out
    assert main(["audit", str(bad), "--git", str(repo), "--ref", "v1.0"]) == 1
    out = capsys.readouterr().out
    assert "FAIL" in out and "TTA200" in out and "fixture:tests/files/good-1.bin" in out
    # the clean tarball still has an untrusted m4 file: fails at a medium threshold
    assert main(["audit", str(clean), "--git", str(repo), "--ref", "v1.0", "--fail-on", "medium"]) == 1


def test_usage_and_input_errors_are_inconclusive(lab, tmp_path, capsys):
    repo, clean, _ = lab
    assert main(["audit", str(clean), "--git", str(repo)]) == 2  # missing --ref
    assert main(["audit", str(tmp_path / "nope.tgz"), "--git", str(repo), "--ref", "v1.0"]) == 2
    assert main(["audit", str(clean), "--git", str(repo), "--ref", "no-such-tag"]) == 2
    assert main(["audit", str(clean), "--git", str(repo), "--ref=--upload-pack=x"]) == 2
    assert (
        main(["audit", str(clean), "--git", str(repo), "--ref", "v1.0", "--trust-dir", "/nonexistent"]) == 2
    )
    assert "error:" in capsys.readouterr().err


def test_size_limit_is_inconclusive(lab, tmp_path):
    repo, _, _ = lab
    big = make_tarball(
        tmp_path / "big.tgz",
        {**BASE_FILES, FIXTURE: XZ_LIKE_FIXTURE, "data/blob.bin": b"x" * (1024 * 1024 + 1)},
    )
    args = ["audit", str(big), "--git", str(repo), "--ref", "v1.0", "--max-member-mb", "1"]
    assert main(args) == 2


def test_json_report(lab, tmp_path):
    repo, _, bad = lab
    out = tmp_path / "r.json"
    assert (
        main(["audit", str(bad), "--git", str(repo), "--ref", "v1.0", "--format", "json", "-o", str(out)])
        == 1
    )
    data = json.loads(out.read_text())
    assert data["verdict"] == "fail" and data["exit_code"] == 1
    assert len(data["inputs"]["tarball"]["sha256"]) == 64
    assert data["inputs"]["tarball"]["stripped_prefix"] == "proj-1.0"
    assert data["severity_counts"]["critical"] == 1
    assert data["findings"][0]["rule"] == "TTA200"
    assert data["status_counts"]["only_in_tarball"] >= 1


def test_sarif_report(lab, tmp_path):
    repo, _, bad = lab
    out = tmp_path / "r.sarif"
    main(["audit", str(bad), "--git", str(repo), "--ref", "v1.0", "--format", "sarif", "-o", str(out)])
    doc = json.loads(out.read_text())
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert rules["TTA200"]["properties"]["security-severity"] == "9.5"
    crit = next(r for r in run["results"] if r["ruleId"] == "TTA200")
    assert crit["level"] == "error"
    assert run["tool"]["driver"]["rules"][crit["ruleIndex"]]["id"] == "TTA200"
    loc = crit["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"] == {"uri": "m4/build-host.m4", "uriBaseId": "TARBALLROOT"}
    assert loc["region"] == {"startLine": 3}
    assert run["invocations"][0]["executionSuccessful"] is True


def test_markdown_report_and_min_severity(lab, tmp_path):
    repo, clean, bad = lab
    out = tmp_path / "r.md"
    main(["audit", str(bad), "--git", str(repo), "--ref", "v1.0", "--format", "markdown", "-o", str(out)])
    md = out.read_text()
    assert md.startswith("# tarball-tag-audit report: **FAIL**")
    assert "| CRITICAL | TTA200 | m4/build\\-host.m4" not in md  # '-' is not escaped
    assert "| CRITICAL | TTA200 | m4/build-host.m4 |" in md
    main(
        ["audit", str(clean), "--git", str(repo), "--ref", "v1.0", "--format", "markdown", "-o", str(out)]
        + ["--min-severity", "high"]
    )
    md = out.read_text()
    assert "No findings at or above high." in md and "omitted" in md


def test_hostile_names_are_neutralised(tmp_path, capsys):
    repo = make_repo(tmp_path / "repo", BASE_FILES)
    evil = "m4/x|y`<img src=x>\x1b[2J.m4"
    tb = make_tarball(tmp_path / "e.tgz", {**BASE_FILES, evil: "dnl\n"})
    assert main(["audit", str(tb), "--git", str(repo), "--ref", "v1.0", "--min-severity", "info"]) == 0
    text = capsys.readouterr().out
    assert "\x1b" not in text and "x|y`<img src=x>?[2J.m4" in text
    out = tmp_path / "e.md"
    main(["audit", str(tb), "--git", str(repo), "--ref", "v1.0", "--format", "markdown", "-o", str(out)])
    md = out.read_text()
    assert "\x1b" not in md and "<img" not in md and "x\\|y\\`&lt;img src=x&gt;?\\[2J.m4" in md
    out = tmp_path / "e.sarif"
    main(["audit", str(tb), "--git", str(repo), "--ref", "v1.0", "--format", "sarif", "-o", str(out)])
    raw = out.read_text()
    assert "\x1b" not in raw
    uris = [
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for r in json.loads(raw)["runs"][0]["results"]
    ]
    assert "m4/x%7Cy%60%3Cimg%20src%3Dx%3E%1B%5B2J.m4" in uris


def test_md_escape():
    assert md_escape("a|b*c_[d]") == "a\\|b\\*c\\_\\[d\\]"
    assert md_escape("<script>&") == "&lt;script&gt;&amp;"


def test_trust_command_and_reuse(lab, tmp_path, capsys):
    repo, clean, _ = lab
    tc = tmp_path / "aclocal"
    tc.mkdir()
    (tc / "libtool.m4").write_text("dnl lt\n")
    store = tmp_path / "trust.json"
    assert main(["trust", "--trust-dir", str(tc), "-o", str(store)]) == 0
    assert "wrote 1 hashes" in capsys.readouterr().err
    args = ["audit", str(clean), "--git", str(repo), "--ref", "v1.0", "--fail-on", "medium"]
    assert main(args + ["--trust-file", str(store)]) == 0
    out = tmp_path / "r.json"
    main(
        args + ["--trust-file", str(store), "--trust-tarball", str(clean), "--format", "json", "-o", str(out)]
    )
    sources = json.loads(out.read_text())["inputs"]["trust_sources"]
    assert sources[0].startswith("file:trust.json") and "sha256=" in sources[1]
    empty = tmp_path / "empty"
    empty.mkdir()
    assert main(["trust", "--trust-dir", str(empty), "-o", str(tmp_path / "t2.json")]) == 2
    (tmp_path / "bad.json").write_text("{}")
    assert main(args + ["--trust-file", str(tmp_path / "bad.json")]) == 2


def test_dir_mode(lab, tmp_path):
    _, clean, _ = lab
    src = tmp_path / "src"
    for rel, data in {**BASE_FILES, FIXTURE: XZ_LIKE_FIXTURE}.items():
        p = src / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data.encode() if isinstance(data, str) else data)
    assert main(["audit", str(clean), "--dir", str(src)]) == 0


def test_every_emitted_rule_has_a_title():
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent / "tarball_audit"
    ids = set()
    for f in root.glob("*.py"):
        ids |= set(re.findall(r'"(TTA\d{3})"', f.read_text()))
    assert ids and ids <= set(RULE_TITLES)
    doc = (root.parent / "docs" / "RULES.md").read_text()
    missing = [i for i in ids if i not in doc and not (130 <= int(i[3:]) <= 133)]
    assert not missing
