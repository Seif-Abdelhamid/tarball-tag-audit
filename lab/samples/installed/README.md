# Synthetic package databases

Hand-written, synthetic package-manager databases for the `installed` check. They follow each
format's layout but are not copies of any real system. `dpkg-reverted.status` reuses the
version string of Debian's revert upload (`5.6.1+really5.4.5-1`, Debian changelog entry by the
Debian Security Team, 2024-03-28).

| File | Expected verdict | Exit |
|---|---|---|
| `dpkg-affected.status` | AFFECTED (liblzma5 + xz-utils 5.6.1-1) | 1 |
| `dpkg-reverted.status` | INCONCLUSIVE by default (REVIEW); NOT AFFECTED with `--trust-really-marker` | 2 / 0 |
| `dpkg-clean.status` | NOT AFFECTED (5.4.5, removed 5.6.0 left only config files) | 0 |
| `apk-installed` | AFFECTED (xz-libs 5.6.0-r0) | 1 |
| `pacman-affected/local` | AFFECTED (xz 5.6.1-1) | 1 |
| `pacman-fixed/local` | NOT AFFECTED (xz 5.6.2-1) | 0 |
