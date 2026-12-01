"""The committed benchmark (bench/results.json -> docs/RESULTS.md) stays consistent and honest."""

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from conftest import make_repo, make_tarball

from bench import render_results, run_bench
from tarball_audit.audit import audit
from tarball_audit.readers import read_git_ref, read_tarball

ROOT = Path(__file__).resolve().parent.parent
RESULTS = json.loads((ROOT / "bench" / "results.json").read_text())
RELEASES = json.loads((ROOT / "bench" / "releases.json").read_text())


def test_results_md_is_rendered_from_results_json():
    assert (ROOT / "docs" / "RESULTS.md").read_text() == render_results.render(RESULTS)
    assert render_results.main(["--check"]) == 0


def test_results_cover_exactly_the_pinned_releases():
    pinned = {(r["project"], r["version"], r["sha256"], r["tag"], r["split"]) for r in RELEASES["releases"]}
    measured = {(r["project"], r["version"], r["sha256"], r["tag"], r["split"]) for r in RESULTS["releases"]}
    assert pinned == measured
    assert {r["split"] for r in RELEASES["releases"]} == {"tuning", "held-out"}


def test_releases_are_pinned_and_from_github_only():
    for r in RELEASES["releases"]:
        assert re.fullmatch(r"[0-9a-f]{64}", r["sha256"]), r
        assert re.fullmatch(r"[0-9a-f]{40}", r["commit"]), r
        for url in (r["url"], r["repo"]):
            parts = urlsplit(url)
            assert parts.scheme == "https" and parts.hostname in run_bench.ALLOWED_HOSTS


def test_every_remaining_high_finding_is_explained():
    rendered = render_results.render(RESULTS)
    assert "not explained" not in rendered
    for r in RESULTS["releases"]:
        assert r["toolchain_trust"]["counts"]["critical"] == 0


def test_results_are_labeled_and_not_overclaimed():
    text = (ROOT / "docs" / "RESULTS.md").read_text()
    assert "synthetic" in text.lower()
    assert "not a real-world" in text or "nothing here is a real-world" in text
    assert "Ground truth is an assumption" in text


def test_refuses_non_github_downloads(tmp_path):
    import pytest

    for url in ("http://github.com/x.tar.gz", "https://example.com/x.tar.gz", "file:///etc/passwd"):
        with pytest.raises(SystemExit):
            run_bench.fetch(url, tmp_path / "x", "0" * 64)
    with pytest.raises(SystemExit):
        run_bench.clone("https://github.com/a/b", "--upload-pack=x", "0" * 40, tmp_path / "r")


def test_fetch_rejects_checksum_mismatch(tmp_path):
    import pytest

    cached = tmp_path / "x.tar.gz"
    cached.write_bytes(b"not the pinned file")
    with pytest.raises(SystemExit):
        run_bench.fetch("https://github.com/o/r/releases/download/v1/x.tar.gz", cached, "0" * 64)
    assert not cached.exists()


def test_injection_uses_release_fixture_and_is_caught(tmp_path):
    fixture = b"\xfd7zXZ\x00" + bytes(range(256)) * 8
    files = {"configure.ac": "AC_INIT\n", "tests/files/blob.xz": fixture}
    repo = make_repo(tmp_path / "repo", files)
    tb = make_tarball(tmp_path / "rel.tar.gz", files)
    tar_tree, git_tree = read_tarball(tb), read_git_ref(repo, "v1.0")
    assert audit(tar_tree, git_tree).exit_code() == 0
    inj_tar, inj_git, used, real = run_bench.inject_xz_shaped(tar_tree, git_tree)
    assert (used, real) == ("tests/files/blob.xz", True)
    assert run_bench.INJECTED_M4 not in tar_tree.entries  # originals untouched
    result = audit(inj_tar, inj_git)
    assert result.exit_code() == 1
    assert any(f.rule == "TTA200" and f.path == run_bench.INJECTED_M4 for f in result.findings)


def test_injection_falls_back_to_synthetic_fixture_when_release_fixtures_are_reviewed(tmp_path):
    fixture = b"\xfd7zXZ\x00" + bytes(range(256)) * 8
    files = {"Makefile.am": "EXTRA_DIST = tests/files/blob.xz\n", "tests/files/blob.xz": fixture}
    repo = make_repo(tmp_path / "repo", files)
    tb = make_tarball(tmp_path / "rel.tar.gz", files)
    inj_tar, inj_git, used, real = run_bench.inject_xz_shaped(read_tarball(tb), read_git_ref(repo, "v1.0"))
    assert (used, real) == (run_bench.SYNTHETIC_FIXTURE, False)
    assert used in inj_git.entries and used in inj_tar.entries
    assert audit(inj_tar, inj_git).exit_code() == 1


def test_analysis_cites_only_known_sources():
    sources = (ROOT / "docs" / "SOURCES.md").read_text()
    known = set(re.findall(r"^\| (S\d+) \|", sources, re.M))
    for doc in ("ANALYSIS.md", "RULES.md"):
        cited = set(re.findall(r"\bS(\d+)\b", (ROOT / "docs" / doc).read_text()))
        assert {f"S{n}" for n in cited} <= known, doc
    analysis = (ROOT / "docs" / "ANALYSIS.md").read_text()
    assert "Andres Freund" in analysis and "unverified" in analysis.lower()
