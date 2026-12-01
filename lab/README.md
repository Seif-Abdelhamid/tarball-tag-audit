# Lab: a tarball-only build trigger, made harmless

This lab rebuilds the *shape* of the CVE-2024-3094 delivery path with the real autotools
toolchain, and nothing else from the incident: no xz code, no payload, no network.

| | Git tag `v1.0` | `variant-a.tar.gz` | `variant-b.tar.gz` |
|---|---|---|---|
| `tests/files/sample-corrupt.bin` (binary fixture with a ROT13 canary string) | yes | yes | yes |
| `m4/toy-host.m4` | no (`m4/` is filled from the toolchain at release time) | toolchain copy, unchanged | tampered copy |
| configure-time effect | | none | slices the fixture, undoes ROT13, writes `lab-canary.txt` |

Both tarballs come from the same tag through the same maintainer steps (`git archive`, copy the
macro into `m4/`, `autoreconf -fi`, `./configure`, `make dist`). The only difference is which
`toy-host.m4` the maintainer's machine supplied, which is the part of a release that a review of
the git tag never sees.

```sh
pip install -e .
sh lab/demo.sh            # builds into lab-out/, audits, shows the canary; exit 0 = all as expected
```

Expected outcomes (checked by `demo.sh`, `tests/test_lab.py` and CI):

| Run | Exit | Why |
|---|---|---|
| audit variant A | 0 | the macro is tarball-only (MEDIUM) but nothing in it touches a fixture |
| audit variant A, `--trust-dir lab/toolchain/aclocal --fail-on medium` | 0 | the macro is byte-identical to the trusted toolchain copy (INFO) |
| audit variant B | 1 | TTA200 CRITICAL in `m4/toy-host.m4` and in the generated `configure` (plus TTA202 `tr` permutation, TTA203 slicing) |
| audit variant B with the same trust | 1 | trust is by hash, so the tampered copy is not laundered by its familiar name and serial line |
| `./configure` from tarball A / B | | no canary / `TTA-LAB-CANARY: harmless marker from a tarball-only m4` |

`samples/installed/` holds synthetic package databases for the `installed` check (see the
README there).

## Safety

- The "payload" is a fixed text string. It is decoded into a file and never executed.
- `demo.sh` runs `./configure` from the lab's own tarballs only, to show the trigger fires; it
  does not run `make` on them.
- No file from any real xz release is used or downloaded.

## Limits of the lab

The tampered macro is deliberately simple: one `tr` substitution and byte slicing, with the
fixture named literally. It shows that the differential isolates the right file and that the
correlation rule fires on real `make dist` output; it is a single synthetic case and is not a
measure of detection rates on real attacks. Indirection that the heuristics miss is listed in
[../docs/RULES.md](../docs/RULES.md).
