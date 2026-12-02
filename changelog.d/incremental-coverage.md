### Changed: scans against the merge base go up as incremental

- A pull or merge request scan that ran against the merge base (sast `--baseline-commit`, secrets over the change's commits) now marks its report `coverage_type: incremental` instead of `partial`. Such a report lists only what the change added. The platform then knows that a result matching a copy of identical code already on the default branch is a new copy, so a decision on the existing copy never hides it. A scan with a baseline is never `full`.

### Upgrade notes

- No pipeline change.
