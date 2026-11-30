### Fixed: the GitHub Action passes `OPENCTEM_CODE_SNIPPETS` to the scanner

- The action never handed `OPENCTEM_CODE_SNIPPETS` to the scanner container, so setting it had no effect on GitHub. The new input `code-snippets` (also on the reusable workflow `scan.yml`) sets it: `false` sends SAST and IaC results without their code (only the hash of the flagged lines), `true` or empty keeps the default (code is sent).
- GitLab needs no change: the job's variables reach the container as they are. The variable is now listed in `docs/gitlab.md`.
