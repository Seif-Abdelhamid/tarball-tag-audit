#!/bin/sh
# Reproducible demo: build the harmless lab, audit both release tarballs, then show that only
# a build from the tampered tarball runs the tarball-only code. Exits non-zero if any expected
# outcome is not met.
#
#   lab/demo.sh [OUT_DIR]     (default: lab-out/; needs autoreconf, automake, make, cc, git)
set -eu
LAB=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-lab-out}
TTA=${TTA:-tarball-tag-audit}
fail=0

sh "$LAB/build_lab.sh" "$OUT"
OUT=$(cd "$OUT" && pwd)

expect() {  # $1 = expected exit code, $2 = label, rest = tarball-tag-audit arguments
  want=$1; label=$2; shift 2
  set +e
  $TTA "$@" > "$OUT/report-$label.txt"
  got=$?
  set -e
  if [ "$got" -eq "$want" ]; then res=ok; else res=UNEXPECTED; fail=1; fi
  printf '%-34s exit %s (expected %s) %s\n' "$label" "$got" "$want" "$res"
}

echo
echo "== audits (reports in $OUT/report-*.txt)"
expect 0 variant-a "audit" "$OUT/variant-a.tar.gz" --git "$OUT/repo" --ref v1.0
expect 0 variant-a-trusted-fail-on-medium "audit" "$OUT/variant-a.tar.gz" --git "$OUT/repo" --ref v1.0 \
  --trust-dir "$LAB/toolchain/aclocal" --fail-on medium
expect 1 variant-b "audit" "$OUT/variant-b.tar.gz" --git "$OUT/repo" --ref v1.0
expect 1 variant-b-trusted "audit" "$OUT/variant-b.tar.gz" --git "$OUT/repo" --ref v1.0 \
  --trust-dir "$LAB/toolchain/aclocal"
grep -q 'TTA200 m4/toy-host.m4' "$OUT/report-variant-b.txt" || { echo "TTA200 missing"; fail=1; }

echo
echo "== what a packager gets from each source (configure only; nothing else is run)"
for v in a b; do
  d="$OUT/packager-$v"
  rm -rf "$d" && mkdir -p "$d"
  tar -xzf "$OUT/variant-$v.tar.gz" -C "$d"
  (cd "$d/canarytool-1.0" && ./configure >/dev/null 2>&1)
  if [ -f "$d/canarytool-1.0/lab-canary.txt" ]; then
    echo "tarball $v: configure decoded the fixture -> $(cat "$d/canarytool-1.0/lab-canary.txt")"
    [ "$v" = b ] || fail=1
  else
    echo "tarball $v: no canary"
    [ "$v" = a ] || fail=1
  fi
done

echo
echo "== installed-version check on synthetic package databases"
S="$LAB/samples/installed"
expect 1 installed-dpkg-affected installed --dpkg-status "$S/dpkg-affected.status"
expect 2 installed-dpkg-reverted installed --dpkg-status "$S/dpkg-reverted.status"
expect 0 installed-dpkg-reverted-trusted installed --dpkg-status "$S/dpkg-reverted.status" --trust-really-marker
expect 1 installed-apk installed --apk-installed "$S/apk-installed"
expect 1 installed-pacman installed --pacman-local "$S/pacman-affected/local"
expect 0 installed-pacman-fixed installed --pacman-local "$S/pacman-fixed/local"

echo
[ "$fail" -eq 0 ] && echo "demo: all expected outcomes met" || echo "demo: UNEXPECTED OUTCOME"
exit "$fail"
