### Changed: image provenance and SBOM are signed attestations

- The images no longer carry buildx attestations inside the index. Verify
  provenance with `gh attestation verify` and the SBOM with
  `cosign verify-attestation --type spdxjson` (docs/images.md).
