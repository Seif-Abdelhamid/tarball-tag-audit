import json
from pathlib import Path

import pytest

from tarball_audit import installed
from tarball_audit.cli import main
from tarball_audit.installed import Verdict, check, judge, upstream_version

SAMPLES = Path(__file__).resolve().parents[1] / "lab" / "samples" / "installed"


@pytest.mark.parametrize(
    ("manager", "version", "upstream"),
    [
        ("dpkg", "5.6.1-1", "5.6.1"),
        ("dpkg", "1:5.6.0-0.2", "5.6.0"),
        ("dpkg", "5.6.1+really5.4.5-1ubuntu0.4", "5.6.1+really5.4.5"),
        ("dpkg", "5.6.1", "5.6.1"),
        ("apk", "5.6.0-r0", "5.6.0"),
        ("apk", "5.6.10-r12", "5.6.10"),
        ("pacman", "5.6.1-2", "5.6.1"),
        ("pacman", "1:5.4.6-1", "5.4.6"),
    ],
)
def test_upstream_version(manager, version, upstream):
    assert upstream_version(manager, version) == upstream


@pytest.mark.parametrize(
    ("upstream", "verdict"),
    [
        ("5.6.0", Verdict.AFFECTED),
        ("5.6.1", Verdict.AFFECTED),
        ("5.6.10", Verdict.NOT_AFFECTED),  # must not prefix-match 5.6.1
        ("5.6.2", Verdict.NOT_AFFECTED),
        ("5.4.5", Verdict.NOT_AFFECTED),
        ("15.6.1", Verdict.NOT_AFFECTED),
        ("5.6.1+really5.4.5", Verdict.REVIEW),
    ],
)
def test_judge(upstream, verdict):
    assert judge(upstream)[0] == verdict


def test_really_marker_trusted_only_by_option_and_only_to_a_clean_version():
    assert judge("5.6.1+really5.4.5", trust_really=True)[0] == Verdict.NOT_AFFECTED
    # a marker that "really" ships another affected version stays under review
    assert judge("5.6.1+really5.6.0", trust_really=True)[0] == Verdict.REVIEW


def _names(result):
    return {(p.name, p.verdict) for p in result.packages}


def test_dpkg_affected_uses_source_field():
    r = check(dpkg_status=SAMPLES / "dpkg-affected.status")
    assert _names(r) == {("liblzma5", Verdict.AFFECTED), ("xz-utils", Verdict.AFFECTED)}
    assert r.exit_code() == 1
    assert {p.source for p in r.packages} == {"xz-utils"}


def test_dpkg_reverted_is_review_by_default_and_clean_with_option():
    r = check(dpkg_status=SAMPLES / "dpkg-reverted.status")
    assert {p.verdict for p in r.packages} == {Verdict.REVIEW}
    assert r.exit_code() == 2 and r.verdict() == "INCONCLUSIVE"
    r2 = check(dpkg_status=SAMPLES / "dpkg-reverted.status", trust_really=True)
    assert {p.verdict for p in r2.packages} == {Verdict.NOT_AFFECTED}
    assert r2.exit_code() == 0


def test_dpkg_config_files_only_is_not_installed():
    r = check(dpkg_status=SAMPLES / "dpkg-clean.status")
    assert _names(r) == {("liblzma5", Verdict.NOT_AFFECTED)}  # xzdec 5.6.0 is removed
    assert r.exit_code() == 0


def test_dpkg_half_installed_still_counts(tmp_path):
    f = tmp_path / "status"
    f.write_text("Package: liblzma5\nStatus: install reinstreq half-installed\nVersion: 5.6.0-0.1\n")
    assert check(dpkg_status=f).exit_code() == 1


def test_apk_origin_and_repeated_keys():
    r = check(apk_installed=SAMPLES / "apk-installed")
    assert _names(r) == {("xz-libs", Verdict.AFFECTED)}
    assert r.packages[0].version == "5.6.0-r0"


def test_pacman_local_dirs():
    assert _names(check(pacman_local=SAMPLES / "pacman-affected" / "local")) == {("xz", Verdict.AFFECTED)}
    fixed = check(pacman_local=SAMPLES / "pacman-fixed" / "local")
    assert _names(fixed) == {("xz", Verdict.NOT_AFFECTED)} and fixed.exit_code() == 0


def test_root_autodetect(tmp_path):
    db = tmp_path / "var/lib/dpkg"
    db.mkdir(parents=True)
    (db / "status").write_bytes((SAMPLES / "dpkg-affected.status").read_bytes())
    r = check(root=tmp_path)
    assert r.databases == [f"dpkg:{db / 'status'}"] and r.exit_code() == 1


def test_no_database_is_inconclusive_not_clean(tmp_path):
    r = check(root=tmp_path)
    assert r.databases == [] and r.exit_code() == 2


def test_unreadable_and_oversized_database_fail_closed(tmp_path, monkeypatch):
    r = check(dpkg_status=tmp_path / "missing")
    assert r.errors and r.exit_code() == 2
    big = tmp_path / "status"
    big.write_text("Package: x\n")
    monkeypatch.setattr(installed, "MAX_DB_BYTES", 4)
    r = check(dpkg_status=big)
    assert "exceeds" in r.errors[0] and r.exit_code() == 2
    assert check(pacman_local=tmp_path / "nodir").exit_code() == 2


def test_affected_wins_over_errors(tmp_path):
    r = check(dpkg_status=SAMPLES / "dpkg-affected.status", apk_installed=tmp_path / "missing")
    assert r.errors and r.exit_code() == 1


def test_db_without_xz_is_clean(tmp_path):
    f = tmp_path / "status"
    f.write_text("Package: bash\nStatus: install ok installed\nVersion: 5.2-1\n")
    r = check(dpkg_status=f)
    assert r.packages == [] and r.exit_code() == 0
    assert "no xz/liblzma packages" in installed.render_text(r)


def test_cli_text_json_and_neutralised_output(tmp_path, capsys):
    f = tmp_path / "status"
    f.write_text(
        "Package: liblzma5\x1b[31m\nStatus: install ok installed\nSource: xz-utils\nVersion: 5.6.1-1\n"
    )
    assert main(["installed", "--dpkg-status", str(f)]) == 1
    out = capsys.readouterr().out
    assert "\x1b" not in out and "AFFECTED" in out
    assert (
        main(["installed", "--dpkg-status", str(SAMPLES / "dpkg-reverted.status"), "--format", "json"]) == 2
    )
    doc = json.loads(capsys.readouterr().out)
    assert doc["verdict"] == "INCONCLUSIVE" and doc["packages"][0]["verdict"] == "review"
    args = ["installed", "--dpkg-status", str(SAMPLES / "dpkg-reverted.status"), "--trust-really-marker"]
    assert main(args) == 0


def test_cli_requires_a_source(capsys):
    assert main(["installed"]) == 2
    assert "give --root" in capsys.readouterr().err
