### Added: the report says which rules a rules path held

- A SAST scan whose `sast-rules` is a path now puts a SHA-256 of the rule files it read (their relative paths and bytes) in the report's tool block, as the content `repository-rules`. OpenCTEM marks a finding fixed only when the scan that no longer reports it ran the same rules.
- When no digest can be made (a link that leaves the rules directory, no `.yml` or `.yaml` file, more than 5000 rule files or 32 MiB, a path that cannot be read), the report says the rules are unknown.
- The image's rules pack and registry packs are reported as before.
- Docs: README.md
