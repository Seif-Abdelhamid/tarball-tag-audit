# tarball-tag-audit

**Does this release tarball contain anything that the git tag it claims to come from does not —
and does any of it run at build time?**

## The problem

In CVE-2024-3094, the XZ Utils 5.6.0 and 5.6.1 backdoor was activated from the **release
tarballs**, not from the repository. GitHub's advisory record for the CVE states that "the
tarballs included extra .m4 files, which contained instructions for building with automake that
did not exist in the repository", which "extract a prebuilt object file from one of the test
archives" (GHSA-rxwq-x6h5-x525). The upstream cleanup commit confirms that the payloads were
"embedded as binary blobs in the test files" and stayed inactive "without inserting a small
trigger code into the build system when the source package was created" (tukaani-project/xz
commit e93e13c8). Credit for the discovery goes to Andres Freund, who reported it publicly on
oss-security on 2024-03-29. How the attack was built and hidden, a timeline from the upstream git
history, and lessons for maintainers and packagers: [docs/ANALYSIS.md](docs/ANALYSIS.md).

So a reviewer reading the git tag saw test files and nothing that executed them; a packager
building from the tarball ran the trigger. Many distribution and internal builds still start from
maintainer-made tarballs, and `make dist` output always differs from the tag (generated
`configure`, `Makefile.in`, copied macros), which makes "just diff it" too noisy to be useful.

## Who it is for

- Distribution and internal package maintainers who build third-party C/C++ code from release
  tarballs.
- Security engineers reviewing a dependency upgrade.
- Upstream maintainers checking their own `make dist` before publishing.

## How it improves the workflow

Instead of a raw diff of hundreds of generated files, every path is put in a class and a status,
and only what can change the build without review is ranked high:

| Class | Only in tarball | Differs from tag |
|---|---|---|
| build logic (`configure.ac`, `*.am`, `CMakeLists.txt`, `meson.build`, ...) | HIGH | HIGH |
| source code | HIGH (LOW if a `.y`/`.l` parent is in git) | HIGH |
| test fixtures | MEDIUM | HIGH |
| m4 macros (`m4/*.m4`) | MEDIUM, INFO if byte-identical to a **trusted** copy | HIGH |
| autotools helpers (`config.guess`, `ltmain.sh`, `po/Makefile.in.in`, ...) | LOW, INFO if trusted | MEDIUM |
| generated autotools output (`configure`, `Makefile.in`, `aclocal.m4`) | LOW | MEDIUM |
| docs, man pages, translations | INFO | LOW |

A familiar file *name* earns nothing: an m4 file is only downgraded when its SHA-256 matches a
file from a toolchain or upstream release the auditor already trusts (their own
`/usr/share/aclocal`, or a verified gettext/libtool release tarball). Each macro's self-declared
version line (e.g. `gettext.m4 serial 78 (gettext-0.22.4)`) is shown as evidence to help find the
right reference copy, but is treated as a claim, not proof.

Inside the drifted build-time files, content heuristics look for the generic mechanics an
xz-style trigger needs, scanning only text nobody reviewed in git (the whole file if it is
tarball-only, only the added lines if a tracked file changed):

- **TTA200 (CRITICAL)**: unreviewed build code names a *binary* test fixture that no build logic
  in git names: the link between "inert test file" and "build system" that only exists in the
  tarball.
- **TTA202**: `tr` mapping a character set onto a permutation of itself (byte substitution).
- **TTA203**: byte slicing (`head -c`, `tail -c`, `dd skip=`, `cut -b`), LOW on its own because
  libtool and gettext use it legitimately.
- **TTA204**: decoded/decompressed data piped into a shell or run by `eval`.
- **TTA205**: a fixture *directory* plus a byte transform (names built from globs).

Each rule, the xz mechanism it generalises, and its measured and known false positives are in
[docs/RULES.md](docs/RULES.md).

The tool fails closed: an archive member it cannot read within its limits makes the run
*inconclusive* (exit 2), never clean. Path traversal, links escaping the tree, duplicate members
and device files are findings in their own right.

## Existing tools and the gap

Reviewed on 2026-11-25 (details and links in [docs/SOURCES.md](docs/SOURCES.md)):

- **diffoscope** shows every difference between two archives or directories, but does not
  separate expected `make dist` output from unreviewed build logic, rank risk, or give a CI
  verdict.
- **CVE-2024-3094 checkers and YARA rules** detect this specific backdoor in installed versions
  or binaries; they do not catch the next tarball-only trigger.
- **SigmaHQ's CVE-2024-3094 rule** detects suspicious `sshd` child processes at runtime, after
  the fact.
- **Single-tree static analyzers** look for xz-like patterns in one source tree without the
  tarball-vs-tag differential that isolates what reviewers never saw.

No tool found in GitHub repository searches performs a threat-ranked tarball-vs-tag
differential.

## Architecture

```
release.tar.gz ──► readers.read_tarball ─┐  stream + hash in memory, never extract;
                                          │  limits, traversal/link/duplicate checks
git repo + tag ──► readers.read_git_ref ──┤  ls-tree / cat-file only (no checkout, no hooks)
   (or a dir)      readers.read_directory ┘
                         │
                         ▼
                  diff.compare  ── .gitattributes export-ignore / export-subst
                         │
                         ▼
          classify.evaluate  ◄── trust.TrustStore (sha256 of trusted toolchain files)
          heuristics.scan    ◄── only unreviewed text of drifted build-time files
                         │
                         ▼
                 audit.AuditResult  → findings (most severe first), exit code 0 / 1 / 2
                         │
                         ▼
                 reports: text | Markdown | JSON | SARIF 2.1.0     (cli.py)
```

Pure Python standard library; no runtime dependencies. `git` is invoked with fixed argument
lists, `GIT_CONFIG_NOSYSTEM=1`, and only read-only plumbing commands. Alongside the package:
`tarball_audit/installed.py` (offline dpkg/apk/pacman check), `lab/` (synthetic autotools lab),
`bench/` (pinned real-release benchmark; the only part that uses the network, and only to
github.com), and `docs/` (rules, sources, analysis, measured results).

## Setup

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt && pip install -e .
pytest
```

## Usage

```sh
# compare a release tarball with the tag it claims to come from (git is read, never checked out)
tarball-tag-audit audit xz-5.6.2.tar.gz --git ./xz --ref v5.6.2

# monorepo: the tarball is one directory of the repository
tarball-tag-audit audit expat-2.6.4.tar.gz --git ./libexpat --ref R_2_6_4 --git-subdir expat

# trust macros your own toolchain ships, or a verified upstream release, then fail on MEDIUM too
tarball-tag-audit audit xz-5.6.2.tar.gz --git ./xz --ref v5.6.2 \
    --trust-dir /usr/share/aclocal --trust-tarball gettext-0.22.4.tar.gz --fail-on medium

# reports for CI: SARIF for code scanning, JSON for pipelines, Markdown for a PR comment
tarball-tag-audit audit pkg-1.2.tar.gz --git . --ref v1.2 --format sarif -o tta.sarif

# save a trust store once and reuse it
tarball-tag-audit trust --trust-dir /usr/share/aclocal -o trust.json
tarball-tag-audit audit pkg-1.2.tar.gz --git . --ref v1.2 --trust-file trust.json
```

Exit codes: **0** pass (nothing at or above `--fail-on`, default `high`), **1** fail,
**2** inconclusive (a member over the size limits, a corrupt archive, an unknown ref, or a usage
error). `--dir DIR` compares with a plain source directory instead of git. Text and Markdown show
findings from `--min-severity` (default `low`) up; JSON and SARIF always contain all of them.
Paths and snippets taken from the tarball are neutralised in every report (control characters
replaced, Markdown/HTML escaped, SARIF URIs percent-encoded), because file names inside a
tarball are attacker-controlled. The SARIF output was checked against the OASIS SARIF 2.1.0 JSON
schema during development.

`--git-subdir DIR` compares with one directory of the repository, for monorepos whose release
tarball is a subdirectory (libexpat's tarball is the `expat/` directory of its repository).

### Installed-version check (CVE-2024-3094)

```sh
tarball-tag-audit installed --root /                          # auto-detect dpkg / apk / pacman DBs
tarball-tag-audit installed --dpkg-status image/var/lib/dpkg/status --format json
tarball-tag-audit installed --root / --trust-really-marker   # accept 5.6.1+really5.4.5 as 5.4.5
```

Reads the package database files directly (dpkg `var/lib/dpkg/status`, apk
`lib/apk/db/installed`, pacman `var/lib/pacman/local/*/desc`), so it also works on an unpacked
container image or a mounted disk. Packages are matched by their source/origin/base package
(`xz-utils` / `xz`), epochs and distribution revisions are stripped, and the upstream version is
compared exactly with 5.6.0 and 5.6.1 (so 5.6.10 does not match). Exit codes: **0** not affected,
**1** affected, **2** inconclusive (no database, unreadable database, or a version that needs
review). dpkg packages that left only configuration files are not counted; half-installed ones
are.

Version strings with a `really` marker are **REVIEW** by default: Debian's security team
reverted to 5.4.5 code under the version `5.6.1+really5.4.5-1` (Debian changelog, 2024-03-28),
and Ubuntu 24.04 still ships `5.6.1+really5.4.5-1ubuntu0.4`, so a plain "5.6.1 means affected"
check is wrong on those systems, while silently trusting any marker would let a mislabeled
package through. `--trust-really-marker` accepts the marker when it names a non-affected
version.

Python API:

```python
from tarball_audit.readers import read_tarball, read_git_ref
from tarball_audit.trust import TrustStore
from tarball_audit.audit import audit

trust = TrustStore()
trust.add_directory("/usr/share/aclocal")
result = audit(read_tarball("xz-5.6.2.tar.gz"), read_git_ref("xz", "v5.6.2"), trust)
for f in result.findings:
    print(f.severity.name, f.rule, f.path, f.message)
raise SystemExit(result.exit_code())
```

## Reproducible demo: the lab

`sh lab/demo.sh` builds a toy autotools project into a local git repository, then makes two
release tarballs from the same tag with real `autoreconf -fi` and `make dist`. In variant B the
maintainer's copy of a toolchain macro (`m4/toy-host.m4`, not in git) is tampered to slice a
ROT13-encoded canary string out of a committed binary test fixture at configure time. The demo
audits both tarballs and runs `./configure` from each:

```
variant-a                          exit 0 (expected 0) ok
variant-a-trusted-fail-on-medium   exit 0 (expected 0) ok
variant-b                          exit 1 (expected 1) ok
variant-b-trusted                  exit 1 (expected 1) ok
tarball a: no canary
tarball b: configure decoded the fixture -> TTA-LAB-CANARY: harmless marker from a tarball-only m4
```

Variant B is flagged with TTA200 CRITICAL in the tampered macro and in the generated
`configure`. The payload is a fixed string written to a file, never executed. This is one
synthetic case that shows the mechanism end to end, not a detection rate; see
[lab/README.md](lab/README.md).

## Measured results

On 19 real, believed-clean releases of 18 C/C++ autotools projects (xz, curl, libarchive, expat,
libssh2, nghttp2, c-ares, flex, pcre2, tmux, libsodium; held out: libffi, htop, oniguruma,
protobuf-c, libevent, jansson, libmaxminddb), audited against their tags on 2026-12-01:

- at the default `--fail-on high`, **4 of 12** tuning releases and **1 of 7** held-out releases
  fail (7 of 12 before the rule changes the measurement led to); **0 CRITICAL** findings on any
  clean release (13 before, all on curl);
- every remaining HIGH finding is an unreviewed generated file (for example libarchive's test
  `list.h`, flex's `skel.c`) that the release process created and git has no template for;
- `--fail-on medium` fails 15 of 19 even with the host toolchain as trust store, so MEDIUM is a
  review queue unless you supply matching gettext/libtool trust sources;
- a harmless, synthetic xz-shaped macro injected into each real tree in memory was caught by
  TTA200 in 19 of 19 trees. That is synthetic, one pattern, and not a real-world detection rate.

Dataset, method, per-release table, every remaining finding explained, and limitations:
[docs/RESULTS.md](docs/RESULTS.md). Reproduce with `python bench/run_bench.py --cache DIR`
(downloads the pinned releases and checks their SHA-256 and tag commits) and
`python bench/render_results.py`.

## Limitations

- Generated files (`configure`, `Makefile.in`) are expected and ranked LOW; proving they match
  their inputs requires regenerating them with the same autotools versions, which this tool
  does not do.
- The trust store only helps when the auditor has the exact toolchain or upstream release
  versions the maintainer used; otherwise tarball-only macros stay at MEDIUM for manual review.
- The project does not contain, download or analyse the malicious xz 5.6.0/5.6.1 artifacts.
- The measured results cover 19 C/C++ autotools releases from GitHub; CMake- or Meson-only
  projects, other languages and other hosting were not measured.
- `.tar.zst` archives are not supported by the Python 3.11–3.13 standard library.
- The installed-version check reads dpkg, apk and pacman databases only (not the RPM database),
  and trusts what the database records; it does not inspect the installed library files.
- The content heuristics are pattern rules over shell text. They miss two-step execution
  (decode to a file, run it later), variable indirection, and non-shell build helpers; see the
  false-negative list in [docs/RULES.md](docs/RULES.md). A clean result means "nothing
  unreviewed looked like this pattern", not "safe".

## Adopting and extending it

**In a packaging or dependency-upgrade pipeline.** Fetch the tarball and the tag, build a trust
store once from sources you have verified, and gate on HIGH:

```sh
tarball-tag-audit trust --trust-dir /usr/share/aclocal \
    --trust-tarball gettext-0.22.5.tar.gz --trust-tarball libtool-2.4.7.tar.gz -o trust.json
git clone --bare --depth 1 --branch v1.2.3 https://example.org/upstream/pkg.git pkg.git
tarball-tag-audit audit pkg-1.2.3.tar.gz --git pkg.git --ref v1.2.3 \
    --trust-file trust.json --format sarif -o tta.sarif      # exit 1 blocks, exit 2 = look at it
```

Treat exit 2 (inconclusive) as a failure in CI; it means part of the input could not be read
within the limits. Keep the JSON or SARIF report with the build record. Review MEDIUM findings
when you upgrade a dependency rather than on every build: on clean releases they are mostly
macro copies your trust store does not know yet (see [docs/RESULTS.md](docs/RESULTS.md)). Adding
the matching upstream gettext/libtool release with `--trust-tarball` removes them.

**As a maintainer.** Run it on your own `make dist` output against the tag you are about to push;
a non-zero exit tells you the release contains build logic that your repository does not.

**Extending it.**

- New path classes or rules: `tarball_audit/classify.py` (`classify_path`, `_RULES`); every rule
  id is documented in [docs/RULES.md](docs/RULES.md) with its rationale and known false
  positives/negatives.
- New content heuristics: `tarball_audit/heuristics.py` (`_scan_lines`); scan only unreviewed
  text and keep TTA200 as the correlation rule.
- New downgrades for false alarms: add one only with a test that a tampered file of the same
  shape still fails (see `tests/test_m7_tuning.py`).
- Measure before and after: add releases to `bench/releases.json` (URL, SHA-256, tag, commit,
  split), run `python bench/run_bench.py --cache DIR` and `python bench/render_results.py`.
  The tests fail if `docs/RESULTS.md` no longer matches `bench/results.json`.

Possible next steps (not done): RPM database support for the installed check; `.tar.zst` via an
optional dependency; treating files that git build logic declares as generated (`BUILT_SOURCES`,
rule targets) as MEDIUM, with tamper tests (see the end of docs/RESULTS.md).

## License

MIT
