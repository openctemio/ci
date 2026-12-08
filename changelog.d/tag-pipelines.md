### Added: opt-in scans of tag pipelines

- The GitLab templates run in tag pipelines when `OPENCTEM_SCAN_TAGS` is `"true"` (default `"false"`: existing pipelines gain no jobs). On GitHub, add the tags to the calling workflow's `push` trigger.
- A tag run scans in full and says so in the log; OpenCTEM judges what is new against the default branch, and the tag's report never closes a finding or records a gate baseline.
- Docs: docs/gitlab.md (Tag pipelines), docs/github.md (Tag pushes)
