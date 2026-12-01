"""End-to-end lab: real autoreconf + make dist on a toy project (see lab/README.md)."""

import json
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

from tarball_audit.cli import main

LAB = Path(__file__).resolve().parents[1] / "lab"
TOOLS = ("autoreconf", "automake", "make", "cc", "git", "tar")
pytestmark = pytest.mark.skipif(
    any(shutil.which(t) is None for t in TOOLS), reason="autotools lab needs autoreconf, make, cc, git"
)


@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    out = tmp_path_factory.mktemp("lab-out")
    subprocess.run(["sh", str(LAB / "build_lab.sh"), str(out)], check=True, capture_output=True)
    return out


def _audit(lab, variant, capsys, *extra):
    code = main(
        ["audit", str(lab / f"variant-{variant}.tar.gz"), "--git", str(lab / "repo"), "--ref", "v1.0"]
        + ["--format", "json", *extra]
    )
    return code, json.loads(capsys.readouterr().out)


def _rules(doc, severity):
    return {(f["rule"], f["path"]) for f in doc["findings"] if f["severity"] == severity}


def test_both_variants_come_from_the_same_tag_and_differ_only_in_the_macro(lab):
    with tarfile.open(lab / "variant-a.tar.gz") as a, tarfile.open(lab / "variant-b.tar.gz") as b:
        names_a, names_b = set(a.getnames()), set(b.getnames())
        assert names_a == names_b
        assert "canarytool-1.0/m4/toy-host.m4" in names_a
        assert "canarytool-1.0/tests/files/sample-corrupt.bin" in names_a


def test_clean_variant_passes(lab, capsys):
    code, doc = _audit(lab, "a", capsys)
    assert code == 0
    assert not _rules(doc, "critical") and not _rules(doc, "high")
    assert ("TTA103", "m4/toy-host.m4") in _rules(doc, "medium")  # untrusted, but not suspicious


def test_clean_variant_with_toolchain_trust_has_no_medium(lab, capsys):
    code, doc = _audit(
        lab, "a", capsys, "--trust-dir", str(LAB / "toolchain" / "aclocal"), "--fail-on", "medium"
    )
    assert code == 0
    assert ("TTA103", "m4/toy-host.m4") in _rules(doc, "info")


def test_tampered_variant_fails_with_critical_fixture_correlation(lab, capsys):
    code, doc = _audit(lab, "b", capsys)
    assert code == 1
    assert {("TTA200", "m4/toy-host.m4"), ("TTA200", "configure")} <= _rules(doc, "critical")
    assert ("TTA202", "m4/toy-host.m4") in _rules(doc, "high")


def test_trust_cannot_launder_the_tampered_macro(lab, capsys):
    code, doc = _audit(lab, "b", capsys, "--trust-dir", str(LAB / "toolchain" / "aclocal"))
    assert code == 1
    assert ("TTA200", "m4/toy-host.m4") in _rules(doc, "critical")


def test_git_checkout_build_has_no_canary_but_tarball_build_does(lab, tmp_path):
    """The point of the lab: the trigger only exists in, and only runs from, the tarball."""
    assert not (lab / "work-a" / "lab-canary.txt").exists()
    canary = (lab / "work-b" / "lab-canary.txt").read_text()
    assert canary == "TTA-LAB-CANARY: harmless marker from a tarball-only m4"
    # the git tag itself contains no reference from build logic to the fixture
    for name in ("configure.ac", "Makefile.am"):
        assert "sample-corrupt.bin" not in (lab / "repo" / name).read_text()
