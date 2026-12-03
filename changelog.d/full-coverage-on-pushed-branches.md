### Changed: a whole-repository scan of any pushed branch reports full coverage

- A push run (no pull or merge request, no merge base) of any branch now reports `coverage_type: full` for a whole-repository scan; before, only the default branch did. The platform decides what that proves: it trusts a full scan only on the default branch or a branch the repository marks protected, and treats every other branch as partial. Pull request and diff scans are unchanged (partial or incremental).
- Docs: https://github.com/openctemio/openctem/blob/develop/server/docs/architecture/shift-left-ci-scanning.md
