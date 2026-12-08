### Added: `trivy-db-repository` input for air-gapped runners

- The GitHub action and the reusable workflow take `trivy-db-repository`, an OCI reference of a mirror of trivy's vulnerability database. It sets `TRIVY_DB_REPOSITORY` for the sca, iac and container scans, so a runner that cannot reach the public registry can scan against its own mirror. Empty (the default) changes nothing. A value that is not an OCI reference is refused before any scan runs.
- Docs: docs/github.md (Inputs)
