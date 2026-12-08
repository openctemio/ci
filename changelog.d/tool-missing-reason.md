### Changed: a scan whose tool is not installed reports `tool_missing`

- When the capability's tool is not on the runner (`trivy is not installed (not found on PATH)`), the status file's `error_class` and the reason sent with the verdict request are now `tool_missing` instead of `scan_failed`, so OpenCTEM can say which tool is missing and what to do. The scan still fails (exit 2); it is never skipped as if it were clean.
- Docs: docs/troubleshooting.md (A tool is not installed), docs/architecture.md
