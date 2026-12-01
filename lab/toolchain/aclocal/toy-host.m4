# toy-host.m4 serial 3 (toy-toolchain 1.0)
dnl Lab stand-in for a macro that a toolchain (gettext, libtool, ...) copies into m4/.
dnl TOY_CHECK_HOST: record the canonical host triplet for the build.
AC_DEFUN([TOY_CHECK_HOST],
[
  AC_REQUIRE([AC_CANONICAL_HOST])
  toy_host="$host"
  AC_SUBST([toy_host])
])
