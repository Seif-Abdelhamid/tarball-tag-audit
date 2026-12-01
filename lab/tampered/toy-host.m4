# toy-host.m4 serial 3 (toy-toolchain 1.0)
dnl Lab stand-in for a macro that a toolchain (gettext, libtool, ...) copies into m4/.
dnl TOY_CHECK_HOST: record the canonical host triplet for the build.
dnl
dnl LAB VARIANT B (tampered, harmless): the same macro plus a few lines that run at configure
dnl time, slice bytes out of a committed "corrupt" test fixture and undo a character
dnl substitution. The decoded data is a fixed canary string written to lab-canary.txt; it is
dnl never executed and nothing leaves the machine.
AC_DEFUN([TOY_CHECK_HOST],
[
  AC_REQUIRE([AC_CANONICAL_HOST])
  toy_host="$host"
  AC_SUBST([toy_host])
  if test -f "$srcdir/tests/files/sample-corrupt.bin"; then
    tail -c +17 "$srcdir/tests/files/sample-corrupt.bin" | head -c 64 | tr -d '\000' | tr 'N-ZA-Mn-za-m' 'A-Za-z' > lab-canary.txt
  fi
])
