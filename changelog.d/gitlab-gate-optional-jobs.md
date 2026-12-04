### Fixed: a capability can be left out of the GitLab all.yml template

- `openctem-gate` needed all four scan jobs, so turning one off (for example `openctem-iac` with `rules: - when: never`) stopped the pipeline from being created. It now needs each job only when it is in the pipeline, and requires the capabilities listed in the new `OPENCTEM_CAPABILITIES` variable (default `sast,sca,secrets,iac`). A job that is turned off but still listed fails the gate as missing.
- `gate`: a scan that ran and failed now fails the gate even when `--expect` leaves its capability out; before, its status was ignored with a warning, so dropping a capability from the list could hide a failure.
- Docs: docs/gitlab.md
