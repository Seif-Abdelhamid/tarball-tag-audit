# CVE-2024-3094: how the XZ Utils backdoor was delivered, and what a defender can check

Analysis-only. This project did not obtain, build or run the malicious 5.6.0/5.6.1 artifacts:
the upstream history was cloned with `--filter=blob:none`, so the removed test-file blobs were
never downloaded. Every fact below carries a source ID from [SOURCES.md](SOURCES.md); anything
only available in sources that could not be fetched is marked **unverified** and is not used by
the tool.

Credit: the backdoor was found and publicly reported by **Andres Freund** (oss-security,
2024-03-29). The upstream cleanup was done by **Lasse Collin**, the XZ Utils maintainer. This
project discovered nothing new about CVE-2024-3094.

## 1. What was affected

- Upstream XZ Utils **5.6.0 and 5.6.1** (S1). CNA (Red Hat) CVSS 3.1 score 10.0,
  `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H`; CVE published 2024-03-29 (S1).
- "Malicious code was discovered in the upstream tarballs of xz, starting with version 5.6.0"
  (S1). The word that matters is **tarballs**.
- Upstream's `doc/SHA256SUMS` lists release files for 5.4.6 and 5.6.2 onward but has no entries
  for 5.6.0 or 5.6.1 (S3).
- Not in the CISA KEV catalog as of 2026-11-25 (S8).

## 2. How it was built and hidden: two halves in two places

The design split the backdoor so that neither half looked like code to the reviewers of the
place it lived in.

| Half | Where it lived | Why reviewers missed it | Source |
|---|---|---|---|
| Payload | binary **test files** committed to git | compressed test data is opaque by design; a corrupt `.xz` file is a normal thing for a compression library to test with | S4: "The executable payloads were embedded as binary blobs in the test files" |
| Trigger | extra **`.m4` files in the release tarball only** | the files did not exist in the repository, so reading git showed nothing; in a tarball, `m4/*.m4` macros copied from the toolchain are expected noise | S2: "The tarballs included extra .m4 files, which contained instructions for building with automake that did not exist in the repository" |

S2 also says the build instructions "extract a prebuilt object file from one of the test
archives", and the upstream revert says the backdoor "was inactive (and thus harmless) without
inserting a small trigger code into the build system when the source package was created" (S4).
So: whoever reviewed git saw inert test data; whoever built from the tarball ran the trigger.

The test files removed by the revert include `tests/files/bad-3-corrupt_lzma2.xz` (512 bytes) and
`tests/files/good-large_compressed.lzma` (35,421 bytes), plus RISC-V test files and edits to
`crc32_fast.c`, `crc64_fast.c` and `crc_common.h` (S4).

**Unverified (not used):** the exact name of the tarball-only macro (widely reported as
`m4/build-to-host.m4`), the exact shell commands in it, the build-time conditions under which it
activated, and the runtime conditions in `sshd`. These are described in the original disclosure,
which could not be fetched from the build environment (SOURCES.md, "Unverified").

### A second, quieter change: the Landlock check

On 2024-02-26 a commit titled "Build: Fix Linux Landlock feature test in Autotools and CMake
builds" (a100f911, Jia Tan) left a single `.` line inside the C test program that CMake compiles
to decide whether the Landlock sandbox is available (S3, S5). A test program that never compiles
means the feature is silently reported as unavailable. Lasse Collin's fix on 2024-03-30 removed
that one character: "CMake: Fix sabotaged Landlock sandbox check. It never enabled it." (f9cf4c05,
S5). Lesson: a build-time feature probe can disable a security feature without any visible error,
and a one-character diff is easy to approve.

## 3. Timeline (from the upstream git history)

| Date | Event | Source |
|---|---|---|
| 2022-05-05 | first commit authored as "Jia Tan" (722 commits under that name across all refs through 2024-03-26) | S3 |
| 2024-02-23 | cf44e4b7 "Tests: Add a few test files." (Jia Tan) | S3, S4 |
| 2024-02-24 | tag v5.6.0 (2d7d862e, Jia Tan) | S3 |
| 2024-02-26 | a100f911 Landlock "fix" with the stray `.` | S3, S5 |
| 2024-03-09 | 6e636819 "Tests: Update two test files." (Jia Tan); tag v5.6.1 (fd1b975b, Jia Tan) | S3, S4 |
| 2024-03-28 | Debian security team uploads `5.6.1+really5.4.5-1`, "Revert back to the 5.4.5-0.2 version" | S9 |
| 2024-03-29 | public disclosure by Andres Freund on oss-security; CVE-2024-3094 published | S1 (disclosure itself unverified, not fetchable) |
| 2024-03-30 | f9cf4c05 Landlock check fixed (Lasse Collin) | S5 |
| 2024-04-08 | e93e13c8 "Remove the backdoor found in 5.6.0 and 5.6.1 (CVE-2024-3094)" (Lasse Collin) | S3, S4 |
| 2024-05-29 | 5.6.2 released (3ec664d3): "Remove the backdoor (CVE-2024-3094)"; IFUNC support removed, "NOT done for security reasons even though the backdoor relied on this code" | S3, S6 |

## 4. Where a defender can catch this, and what each layer costs

| Layer | Question | Example | Catches | Misses |
|---|---|---|---|---|
| **Pre-build** (this tool) | does the tarball add build-time logic that git does not have, and does it reach into test data? | `tarball-tag-audit audit` | the delivery path: tarball-only macros, unreviewed build logic, the macro → fixture link (TTA200) | backdoors committed to git in readable form; triggers that only use fixtures already named by reviewed build logic |
| **Installed inventory** | is an affected version installed? | `tarball-tag-audit installed`, distro advisories | hosts that installed 5.6.0/5.6.1 | the next, unnamed backdoor; version strings like `5.6.1+really5.4.5` need care (S9) |
| **Runtime** | did `sshd` spawn something odd? | SigmaHQ `proc_creation_lnx_exploit_cve_2024_3094_sshd_child_process.yml` (S7) | use of this backdoor after the fact | everything before execution |

The layers are complementary. Only the pre-build check works before the code ever runs, and it
does not depend on knowing this specific payload. Its cost is noise: [RESULTS.md](RESULTS.md)
measures that on 19 real releases (5 of 19 still need a human look at the default threshold,
0 CRITICAL), and the synthetic lab and injection show the core rule firing. Neither is a
real-world detection rate.

## 5. Lessons

### For maintainers

1. **Make the tarball reproducible from the tag**, or ship `git archive` tarballs and let
   builders run `autoreconf` with their own toolchain: that leaves far less unreviewed space
   (the generated files then come from the builder's reviewed toolchain, not from the release
   machine). If you must ship `make dist` output, publish how to regenerate it and which
   autotools versions you used.
2. **Commit your `m4/` directory** (or pin the exact gettext/libtool/gnulib versions), so that
   reviewers and auditors can tell a toolchain copy from a new macro by hash.
3. **Treat binary test data as code-adjacent.** Record how each fixture was generated (a script
   in git that recreates it), and review changes to fixtures with the same care as code.
4. **Review build-system "fixes" that touch feature probes** as security changes: a probe that
   cannot compile disables the feature silently (a100f911 → f9cf4c05).
5. **Run a tarball-vs-tag check before publishing** your own release; the tool's exit code works
   as a release-pipeline gate.

### For packagers and internal build teams

1. **Build from the tag where possible**; where the tarball is required, audit it against the
   tag and keep the report with the build record.
2. **Supply real trust sources.** Hash-based trust only helps with the exact macro versions the
   maintainer used: the host toolchain changed no default-threshold verdict in the benchmark.
   Keep a trust store built from verified upstream gettext/libtool/autoconf-archive releases.
3. **Gate on HIGH, review MEDIUM.** On clean releases MEDIUM is mostly untrusted macro copies and
   vendored submodules; HIGH and CRITICAL are rare enough to block on.
4. **Do not trust version numbers blindly** in either direction: `5.6.1+really5.4.5` is not
   affected; a renamed package could be (S9).

### For security teams

1. Put the three layers in place (pre-build, inventory, runtime); each misses what the others
   catch.
2. Track maintainers' release processes as part of third-party risk: who builds the tarball, on
   which machine, and whether it can be reproduced.
3. When a tool reports "clean", read it as "nothing unreviewed matched these patterns". The
   false-negative list in [RULES.md](RULES.md) is part of the result.
