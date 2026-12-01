#!/bin/sh
# The fixture is only checked for existence and size, like an inert "corrupt input" test file.
f="${srcdir:-.}/tests/files/sample-corrupt.bin"
test -s "$f" || { echo "missing $f"; exit 1; }
./canarytool >/dev/null
