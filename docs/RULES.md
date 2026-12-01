# Rules

Every finding has a rule id. Severities are the defaults; the trust store and the generated-source
check can lower some of them (shown in the message and evidence). The default CI threshold is
`--fail-on high`.

Source references (S1–S8) are listed in [SOURCES.md](SOURCES.md).

## TTA1xx: differential (where did something unreviewed appear?)

| Rule | Default | Condition |
|---|---|---|
| TTA101 | HIGH | build logic (`configure.ac`, `*.am`, `CMakeLists.txt`, `meson.build`, ...) only in the tarball |
| TTA102 | HIGH | tracked build logic differs in the tarball |
| TTA103 | MEDIUM (INFO if trusted) | m4 macro only in the tarball |
| TTA104 | HIGH (LOW if trusted) | tracked m4 macro differs |
| TTA105 | HIGH (LOW if byte-identical to another git file, if it is a git `X.in` template with only `@VAR@` filled in, or if a `.y`/`.l` parent is in git) | source file only in the tarball |
| TTA106 | HIGH (LOW if the only edits are release stamps, see below) | tracked source file differs |
| TTA107 | MEDIUM | test fixture only in the tarball |
| TTA108 | HIGH | tracked test fixture differs |
| TTA109 | LOW | generated autotools output (`configure`, `Makefile.in`, `aclocal.m4`, `aminclude_static.am`) only in the tarball |
| TTA110 | MEDIUM | generated autotools output committed in git but different in the tarball |
| TTA111 / TTA112 | LOW / MEDIUM (INFO / LOW if trusted) | autotools/gettext helper only in the tarball / differs |
| TTA113 / TTA114 | INFO / LOW | docs or translations only in the tarball / differ |
| TTA115 / TTA116 | MEDIUM | any other file only in the tarball / differs |
| TTA120 | LOW | tracked build logic or source missing from the tarball (not `export-ignore`) |
| TTA121 | HIGH | type changed (e.g. file in git, symlink in the tarball) |
| TTA122 | MEDIUM / INFO | executable bit added / removed in the tarball |
| TTA123 | MEDIUM | symlink only in, or changed in, the tarball |
| TTA124 | INFO | differs, but the path has `export-subst` |
| TTA125 | MEDIUM | inside a git submodule: not verifiable against this repository |
| TTA130–TTA133 | HIGH | archive structure a normal `make dist` never produces: unsafe path, link escaping the root, duplicate member, device/FIFO |

**xz mechanism generalised.** GHSA-rxwq-x6h5-x525 (S2): "The tarballs included extra .m4 files
... that did not exist in the repository". TTA103 is exactly that case; TTA101/TTA102/TTA104 cover
the same trick in any other build file.

**Downgrades added after measuring real releases (M7, [RESULTS.md](RESULTS.md)).** Each one is
narrow on purpose and has a test that a tampered file of the same shape stays HIGH:

- *Release stamp* (TTA106 → LOW): every edited line, compared in order, is `#define NAME value`;
  the same names are removed and added; each new value is a string literal without escapes or a
  number. curl's `curlver.h` (`"8.11.0-DEV"` → `"8.11.0"`, timestamp) and libssh2's `libssh2.h` are
  this shape. A new value that is an identifier stays HIGH: `#define f system` changes what code
  calls.
- *Template output* (TTA105 → LOW): the file equals its git template `X.in` with each `@VAR@`
  replaced by at most 200 characters on one line containing no `;`, `{`, `}`, backtick, `$` or
  backslash (nghttp2's `nghttp2ver.h`).
- *Copy of a reviewed file* (TTA105 → LOW): byte-identical to a non-empty file elsewhere in git
  (c-ares ships `ares_build.h.dist` as `ares_build.h`).
- *Included build files*: files reached by `include` (automake/make), `include()` (CMake) or
  `m4_include`/`sinclude` from git build logic count as reviewed build logic for the fixture
  rules (curl and libssh2 list fixtures in `Makefile.inc`).

**Known false positives.** Autotools tarballs legitimately add `m4/*.m4` copies of gettext,
libtool and gnulib macros (TTA103). On the official xz 5.6.2 tarball, 16 tarball-only m4 files
stay MEDIUM unless the auditor trusts a matching toolchain or upstream release
(`--trust-dir`, `--trust-tarball`). Bison/flex output is downgraded only when its `.y`/`.l`
parent is in git.

## TTA2xx: content heuristics (does the unreviewed text do xz-like things?)

Scope: only build-time files (m4, build logic, generated autotools output, helpers, other text
files, and shell scripts) whose content was **never reviewed in git**: the whole file when it
exists only in the tarball, only the added logical lines when a tracked file differs. Files
byte-identical to a trusted copy are skipped. Backslash-continued lines are joined first.

| Rule | Default | Condition |
|---|---|---|
| TTA200 | **CRITICAL** | unreviewed build-time text names a **binary** test fixture (compressed magic, NUL byte, or entropy > 7 bits/byte) that no build logic in git names |
| TTA201 | HIGH | same, for a text fixture |
| TTA202 | HIGH | `tr SET1 SET2` where SET2 is a reordering of SET1 (≥ 3 distinct characters, no options): a byte-substitution cipher |
| TTA203 | LOW | byte slicing: `head -c`, `tail -c`, `dd ... skip=/count=/bs=`, `cut -b` |
| TTA204 | HIGH | decoding/decompression (`xz -d`, `xzcat`, `gzip -d`, `base64 -d`, `openssl ... -d`, ...) piped into `sh`/`bash`/`$SHELL` in the same command, or run in a command substitution that `eval` executes |
| TTA205 | HIGH | no fixture named, but a fixture **directory** that no git build logic names is referenced in a file that also has TTA202/203/204 (names built from globs or concatenation) |
| TTA209 | MEDIUM | build-time file too large to scan (over `keep_build_content_bytes`, default 16 MiB) |

**xz mechanism generalised.** S2: the extra m4 files "extract a prebuilt object file from one of
the test archives"; S4: the payloads were "embedded as binary blobs in the test files" and were
inactive without "a small trigger code into the build system". So the core signal is a link that
only exists outside git: unreviewed build code → a binary fixture (TTA200). TTA202–TTA204 are the
generic primitives needed to turn fixture bytes into code (substitute, slice, decode, execute).
The exact shell commands in the real trigger are described in the original disclosure, which this
project could not fetch (see SOURCES.md "Unverified"); the rules are therefore built from the
generic mechanism, not from a copy of the malicious script.

**Known false positives (measured on the official xz 5.6.2 tarball vs tag v5.6.2).**

- `cut -b` in libtool's `libtool.m4`/`configure` and in automake's `dist-hook`-style snapshot
  logic, and `dd bs=1 count=1 skip=4` in gettext's `lib-prefix.m4` (ELF class probe). That is why
  TTA203 alone is LOW and only adds context to other rules.
- Automake's `distcheck` target decompresses tarballs (`bzip2 -dc ... | $(am__untar)`) and uses
  `eval GZIP= gzip ...`. TTA204 therefore requires a shell as the pipe target in the same command
  and `eval` directly on a command substitution; with those conditions xz 5.6.2 produces no TTA204.
- A generated `Makefile.in` that lists fixtures in `EXTRA_DIST` is expected when the git
  `Makefile.am` names them too (fixture references are checked against all git build logic).

**Measured on 19 real releases (M7).** After the changes above, 5 of 19 clean releases still fail
at `--fail-on high`, all on unreviewed generated sources (libarchive `list.h`, curl
`tool_hugehelp.c`, flex `skel.c`, libevent `regress.gen.*`, expat `expat_config.h`) or on
`doc/*/Makefile` files written by a git script; none is CRITICAL. Details per file in
[RESULTS.md](RESULTS.md).

**Known false negatives (limitations).**

- A fixture that reviewed git build logic already names (for example in `EXTRA_DIST`) does not
  raise TTA200 when unreviewed code reads it, because the name alone no longer separates the
  trigger from normal use. The byte-transform rules (TTA202/TTA204) and TTA103 for an untrusted
  macro still apply. Found while building the M7 injection benchmark (curl's certificates).

- Two-step execution (`xz -dc f > tmp; sh tmp`), indirection through variables
  (`tr "$a" "$b"`), and code in other languages (Python/Perl build helpers) are not decoded.
- Fixture names shorter than 6 characters are matched only by full path, to avoid noise.
- Text that is only produced at build time (e.g. by `m4` expansion of quoted fragments) is not
  reconstructed. The differential rules (TTA1xx) still flag the file that carries it.
