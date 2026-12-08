### Added: scan the whole git history for secrets on a schedule

- `--secrets-history all` (`OPENCTEM_SECRETS_HISTORY=all`, the action and reusable workflow input `secrets-history: all`) makes the secrets scan cover every commit reachable from HEAD instead of the checked-out files, so a secret removed from the files but still in old commits is found. It is meant for a scheduled pipeline on the default branch; OpenCTEM records it as a full scan, not a diff.
- A pull or merge request still scans only its own commits. A scan of a subdirectory refuses `all`. A shallow clone is scanned with a warning that names the fix; the reusable workflow clones the full history for the secrets job when `secrets-history` is `all`.
- Docs: docs/github.md (Scheduled scan of the whole history), docs/gitlab.md (Scheduled scan of the whole history), README.md
