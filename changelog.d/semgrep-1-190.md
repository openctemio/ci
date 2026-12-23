### Changed: Semgrep 1.190.0 in `ci-semgrep`

- The image carries Semgrep 1.190.0 and the current versions of its Python packages.
- `scripts/lock-semgrep.sh` writes the lock file; the pin check fails when a later re-lock drops a version listed in `images/semgrep/overrides.txt`.
- The other images do not carry Semgrep and do not change.
