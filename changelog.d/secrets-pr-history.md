### Fixed: the reusable workflow gives the secrets job on pull requests the history it scans

- The reusable workflow cloned with depth 1 for the secrets job, so a pull request's secrets scan fell back to scanning files instead of the commits the pull request adds. The job now checks out the full history on pull requests, like the sast job. Other events keep the depth-1 clone.
- Docs: docs/github.md
