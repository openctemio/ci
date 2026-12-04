### Fixed: clear errors and a working sca job on locked-down and air-gapped runners

- A tool's error now shows the last lines it printed, where its fatal error is; before, the first 16 KiB were kept and a long warning list pushed the cause out of the job log.
- A failed tool's error ends with the fix when its output says what went wrong: a vulnerability database that cannot be downloaded (air-gapped runner: mirror it with `TRIVY_DB_REPOSITORY`), a full disk, an untrusted certificate (`SSL_CERT_FILE`), a registry rules pack that cannot be fetched, or a directory the job's user cannot write. A timeout names `--timeout` and `--target`; a read-only temporary directory names `TMPDIR`.
- sca, iac and container scans no longer fail when the image runs as another user than uid 1001 (OpenShift, a Kubernetes `runAsUser`): trivy then gets a private cache of the job instead of the image's, and the log says so.
- Docs: docs/gitlab.md (Air-gapped runners, Locked-down runners)
