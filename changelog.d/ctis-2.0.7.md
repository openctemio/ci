### Fixed: trivy's package status is no longer reported as an assessment

- A dependency, image or configuration result from trivy no longer carries trivy's status (`fixed`, `affected`, `will_not_fix` and the others) as an impact assessment of your product. The status is still in the result's native data, and the fixed versions are still listed.

### Changed: the length of a short secret is no longer sent

- A secret scan result sends the secret's length only when the secret has 16 characters or more.
