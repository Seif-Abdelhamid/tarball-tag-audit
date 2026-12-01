#!/bin/sh
# Build the harmless tarball-tag-audit lab with the real autotools toolchain.
#
#   lab/build_lab.sh [OUT_DIR]        (default: lab-out/)
#
# 1. Creates a local git repository for the toy project "canarytool" and tags v1.0. The tag
#    contains a binary "corrupt input" test fixture with a ROT13-encoded canary string in it.
# 2. Makes two release tarballs from that same tag, the way a maintainer would: copy the
#    toolchain macro into m4/, `autoreconf -fi`, `./configure`, `make dist`.
#      variant-a.tar.gz  clean: m4/toy-host.m4 copied unchanged from lab/toolchain/aclocal
#      variant-b.tar.gz  tampered: m4/toy-host.m4 replaced by lab/tampered/toy-host.m4, which
#                        decodes the canary from the fixture at configure time
# Nothing here is downloaded, no network is used, and the decoded data is a fixed string that
# is written to a file and never executed.
set -eu

LAB=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-lab-out}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
CANARY='TTA-LAB-CANARY: harmless marker from a tarball-only m4'

export GIT_AUTHOR_NAME=lab GIT_AUTHOR_EMAIL=lab@example.invalid
export GIT_COMMITTER_NAME=lab GIT_COMMITTER_EMAIL=lab@example.invalid
export GIT_AUTHOR_DATE='2026-01-01T00:00:00Z' GIT_COMMITTER_DATE='2026-01-01T00:00:00Z'
export GIT_CONFIG_NOSYSTEM=1 HOME="$OUT" LC_ALL=C

rm -rf "$OUT/repo" "$OUT/work-a" "$OUT/work-b" "$OUT"/variant-*.tar.gz
cp -R "$LAB/toyproj" "$OUT/repo"
mkdir -p "$OUT/repo/tests/files"
# 16-byte header with NUL bytes (so it is a binary file), then the ROT13 canary, then padding.
{
  printf '\000\001\002\003TOYFIX01\000\000\000\000'
  printf '%s' "$CANARY" | tr 'A-Za-z' 'N-ZA-Mn-za-m'
  printf '\000\000\000\000\000\000\000\000'
} > "$OUT/repo/tests/files/sample-corrupt.bin"

git -C "$OUT/repo" init -q -b main
git -C "$OUT/repo" add -A
git -C "$OUT/repo" commit -q -m "canarytool 1.0"
git -C "$OUT/repo" tag v1.0

make_release() {  # $1 = variant letter, $2 = m4 file to place in m4/
  work="$OUT/work-$1"
  mkdir -p "$work"
  git -C "$OUT/repo" archive --format=tar v1.0 | tar -x -C "$work"
  mkdir -p "$work/m4"
  cp "$2" "$work/m4/toy-host.m4"
  (
    cd "$work"
    autoreconf -fi >autoreconf.log 2>&1
    ./configure >configure.log 2>&1
    make dist >dist.log 2>&1
  )
  mv "$work/canarytool-1.0.tar.gz" "$OUT/variant-$1.tar.gz"
}

make_release a "$LAB/toolchain/aclocal/toy-host.m4"
make_release b "$LAB/tampered/toy-host.m4"
echo "lab built in $OUT: repo/ (tag v1.0), variant-a.tar.gz, variant-b.tar.gz"
