### Security: scanners no longer use configuration files of the scanned repository

- Container scans no longer read `trivy.yaml`, `.trivyignore` or `trivy-secret.yaml` from the checkout, and secret scans no longer honour `.gitleaksignore` or `.betterleaksignore` in it. The other trivy scans already ignored these files. Every scanner except the SAST engine now starts in an empty directory outside the checkout.
- A secret scan of a pull request also reads files that `.gitattributes` marks as binary or without a diff, and what a merge commit itself adds. Each secret scan first checks itself with a made-up secret and fails when an ignore file could hide it.
- The registry login of trivy is used only for the registry of the scanned image and the registries named in `TRIVY_DB_REPOSITORY`, `TRIVY_JAVA_DB_REPOSITORY` and `TRIVY_CHECKS_BUNDLE_REPOSITORY`. A scan of files no longer uses the Maven, git and Terraform logins in the job's home directory.
- When the repository contains such a file, the log, the step summary, the report and the gate say that it was not used. To accept a result, request an exception in `.openctem.yml` (docs/repository-file.md) or decide it in OpenCTEM, with a suppression rule or an imported VEX document. A pipeline that needs its own secret rules sets `BETTERLEAKS_CONFIG` or `BETTERLEAKS_CONFIG_TOML`.

### Upgrade notes: settings that no longer reach a scanner

- `TRIVY_SERVER` and `TRIVY_TOKEN` have no effect. The log names every `TRIVY_*`, `SEMGREP_*` or `BETTERLEAKS_*` variable that a scanner does not get.
- Of several comma-separated logins in `TRIVY_USERNAME` and `TRIVY_PASSWORD` only the first is used. Use a docker login for each registry instead.
- Projects with parents in a private Maven repository need a `settings.xml` named in `OPENCTEM_MAVEN_SETTINGS` (docs/repository-file.md). Private Terraform modules that need a git login are not downloaded.
