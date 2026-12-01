# Sources

Every incident fact used in this project, with the primary source it was checked against.
Checked on 2026-11-25. Credit: the backdoor was found and publicly reported by **Andres
Freund** (oss-security, 2024-03-29). Upstream cleanup by **Lasse Collin** (XZ Utils maintainer).
This project discovered nothing new about CVE-2024-3094; it builds a defensive check from the
published facts.

## Primary sources consulted

| ID | Source | How it was read |
|---|---|---|
| S1 | CVE record CVE-2024-3094 (CNA: Red Hat), `CVEProject/cvelistV5` `cves/2024/3xxx/CVE-2024-3094.json` — https://github.com/CVEProject/cvelistV5/blob/main/cves/2024/3xxx/CVE-2024-3094.json | fetched raw JSON |
| S2 | GitHub advisory GHSA-rxwq-x6h5-x525 (unreviewed, alias CVE-2024-3094), `github/advisory-database` — https://github.com/github/advisory-database/blob/main/advisories/unreviewed/2024/03/GHSA-rxwq-x6h5-x525/GHSA-rxwq-x6h5-x525.json | fetched raw JSON |
| S3 | Upstream git repository https://github.com/tukaani-project/xz (commit metadata, tags, commit messages, NEWS, doc/SHA256SUMS) | `git clone --filter=blob:none`; only text blobs were read; the removed test-file blobs were **not** downloaded |
| S4 | Upstream revert commit e93e13c8b3bec925c56e0c0b675d8000a0f7f754 "Remove the backdoor found in 5.6.0 and 5.6.1 (CVE-2024-3094)" — https://github.com/tukaani-project/xz/commit/e93e13c8b3bec925c56e0c0b675d8000a0f7f754 | commit message + `--stat` |
| S5 | Upstream commit f9cf4c05 "CMake: Fix sabotaged Landlock sandbox check." — https://github.com/tukaani-project/xz/commit/f9cf4c05 | diff |
| S6 | Upstream NEWS for 5.6.2 (tag v5.6.2) — https://github.com/tukaani-project/xz/blob/v5.6.2/NEWS | file at tag |
| S7 | SigmaHQ rule `rules-emerging-threats/2024/Exploits/CVE-2024-3094/proc_creation_lnx_exploit_cve_2024_3094_sshd_child_process.yml` — https://github.com/SigmaHQ/sigma | fetched raw |
| S9 | Debian/Ubuntu `xz-utils` package changelog, entry `5.6.1+really5.4.5-1` (unstable) — https://changelogs.ubuntu.com/changelogs/pool/main/x/xz-utils/xz-utils_5.6.1+really5.4.5-1ubuntu0.4/changelog | fetched 2026-11-29; the same text is in `/usr/share/doc/liblzma5/changelog.Debian.gz` of the Ubuntu 24.04 build environment |
| S10 | Benchmark dataset (M7): 19 release tarballs and tags of 18 projects, each URL, SHA-256 and tag commit pinned in [bench/releases.json](../bench/releases.json); per-file explanations of remaining findings checked against each project's own git build logic | downloaded from GitHub release assets and shallow-cloned on 2026-12-01; xz-5.6.3.tar.gz matches upstream `doc/SHA256SUMS` (tukaani-project/xz at v5.8.1); other checksums are as downloaded, no signatures verified |
| S8 | CISA KEV catalog JSON, `cisagov/kev-data` — https://github.com/cisagov/kev-data | fetched; CVE-2024-3094 is **not** listed (0 matches on 2026-11-25) |

Not reachable from the build environment (DNS/egress blocked): openwall.com (the original
disclosure, https://www.openwall.com/lists/oss-security/2024/03/29/4), nvd.nist.gov,
tukaani.org, access.redhat.com, cisa.gov. Facts that are only available there are listed
under "Unverified" and are not used by the tool.

## Verified facts

| Fact | Source |
|---|---|
| Affected upstream versions: 5.6.0 and 5.6.1; CNA default status "unaffected" | S1 |
| CNA CVSS 3.1: 10.0, `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H`; CVE published 2024-03-29 | S1 |
| "Malicious code was discovered in the upstream tarballs of xz, starting with version 5.6.0" | S1 |
| "The tarballs included extra .m4 files, which contained instructions for building with automake that did not exist in the repository" ... "extract a prebuilt object file from one of the test archives" | S2 |
| The backdoor "was inactive (and thus harmless) without inserting a small trigger code into the build system when the source package was created" | S4 |
| "The executable payloads were embedded as binary blobs in the test files" | S4 |
| Test files removed by the revert include `tests/files/bad-3-corrupt_lzma2.xz` (512 bytes) and `tests/files/good-large_compressed.lzma` (35421 bytes), plus RISC-V and other test files and edits to `crc32_fast.c`, `crc64_fast.c`, `crc_common.h` | S4 |
| Reverted commits include cf44e4b7 "Tests: Add a few test files." (Jia Tan, 2024-02-23) and 6e636819 "Tests: Update two test files." (Jia Tan, 2024-03-09) | S3, S4 |
| Tags: v5.6.0 at 2d7d862e (2024-02-24, Jia Tan); v5.6.1 at fd1b975b (2024-03-09, Jia Tan); v5.6.2 at 3ec664d3 (2024-05-29, Lasse Collin) | S3 |
| Commits authored as "Jia Tan" span 2022-05-05 to 2024-03-26 (author dates, all refs; 722 commits, re-counted 2026-12-01) | S3 |
| The revert e93e13c8 is dated 2024-04-08 (Lasse Collin) and reverts cf44e4b7, 3060e107, e2870db5, 0b4ccc91, a3a29bbd, 82ecc538, 8c9b8b20 and 6e636819 "without making any other changes" | S3, S4 |
| A CMake Landlock feature test was broken by a single stray `.` line (added in a100f911, Jia Tan, 2024-02-26) and fixed in f9cf4c05 "Fix sabotaged Landlock sandbox check. It never enabled it." (Lasse Collin, 2024-03-30) | S3, S5 |
| 5.6.2 (2024-05-29) release notes: "Remove the backdoor (CVE-2024-3094)"; IFUNC support removed, "NOT done for security reasons even though the backdoor relied on this code" | S6 |
| Upstream `doc/SHA256SUMS` lists release files for 5.4.6 and 5.6.2+ but **no** 5.6.0 or 5.6.1 entries | S3 |
| Debian's revert upload `5.6.1+really5.4.5-1` (urgency=critical, 2024-03-28, "Non-maintainer upload by the Security Team. Revert back to the 5.4.5-0.2 version") keeps the 5.6.1 number while shipping 5.4.5 code; Ubuntu 24.04 still carries that version string (`5.6.1+really5.4.5-1ubuntu0.4` in the build environment, 2026-11-29). A naive "5.6.1 = affected" check therefore misreports these systems | S9 |
| SigmaHQ already ships a runtime rule (sshd parent, `sh -c`/`bash -c`, user root), referencing amlweems/xzbot | S7 |

## Unverified (not used by the tool, labeled where mentioned)

- The exact name of the tarball-only m4 file (widely reported as `m4/build-to-host.m4`) and its
  content. S2 confirms "extra .m4 files" only; the name is in the openwall disclosure, which
  could not be fetched.
- Build-time activation conditions (x86-64 Linux, GCC + GNU ld, Debian/RPM build) and runtime
  conditions (sshd, environment checks), and the observed symptoms (CPU use, slower SSH logins,
  Valgrind errors). All from the original disclosure; S4 corroborates only increased CPU load
  "on machines that see lots bots poking at the SSH port".
- Which distribution packages shipped the affected versions.

## Prior-art / gap check (2026-11-25)

| Tool | What it does | Why it is not this |
|---|---|---|
| diffoscope (reproducible-builds; GitHub mirrors e.g. anthraxx/diffoscope) | recursive content diff of archives and directories | reports all differences; no expected-generated vs build-logic classification, risk ranking or CI verdict |
| harekrishnarai/xz-utils-vuln-checker, devjanger/CVE-2024-3094-XZ-Backdoor-Detector, infosecsingh/xz-backdoor-detector | version / installed-library checks for this CVE | specific to this backdoor after it is installed |
| fevar54/Detectar-Backdoor-en-liblzma-de-XZ-utils-CVE-2024-3094- | YARA rule for the liblzma payload | binary signature of this payload only |
| Pavloviceva/malicious-code-checker | single-tree heuristics (folder/file/build-script/correlation rules) | no git-vs-tarball differential: cannot isolate what reviewers never saw |
| SigmaHQ CVE-2024-3094 rule (S7) | runtime detection on sshd children | after-the-fact, not pre-build |

GitHub repository searches with the queries "tarball git tag compare release", "release
tarball provenance git", "dist tarball diff git", "tarball-vs-git", "tarball verify git",
"tarball reproducible autotools" returned no threat-ranked tarball-vs-tag auditor.

## Log4Shell (BACKLOG A1.3) skipped

Checked before choosing this topic: Logpresso `log4j2-scan`
(https://github.com/logpresso/CVE-2021-44228-Scanner) already scans nested JARs for the whole
Log4j CVE chain and can patch out JndiLookup; CISA's archived `log4j-scanner`
(https://github.com/cisagov/log4j-scanner) and SigmaHQ's `web_cve_2021_44228_log4j*.yml`
rules cover scanning and detection. A remediation-verification lab would duplicate them.
