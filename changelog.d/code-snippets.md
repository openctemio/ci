### Added: SAST and IaC results show their code

- `openctem-ci scan --capability sast|iac` reads, for every result, the flagged lines and five lines around them from the checked-out tree, for the finding, its related locations and each data flow step (ctis/v2/codesnippet). Semgrep without a login writes "requires login" instead of the matched lines, so its findings reached OpenCTEM with no code; they now show it. opengrep results keep the code opengrep gives and get the lines around it.
- Reading stays inside the repository (`os.Root`: no `..`, no symbolic link out), with caps (20 flagged lines and 4 KB, 40 lines and 6 KB of context, lines up to 1 KB, files up to 16 MB); binary and minified lines give no code. Credentials in the code and every raw secret of the run are masked; a secret finding is never read. The finding's key stays the hash of the unmasked flagged lines.
- `OPENCTEM_CODE_SNIPPETS=false` turns it off: only the hash of the flagged lines leaves the job, as before.
