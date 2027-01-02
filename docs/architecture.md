# openctem-ci architecture

`openctem-ci` runs one scan capability in a CI job and reports it to
OpenCTEM. It is the CI half of the platform's scanning: the sensor daemon
runs long-lived, platform-dispatched scans; CI jobs run this binary in a
small per-tool image. Both produce the same CTIS reports.

## Flow of `openctem-ci scan`

```
CI job ── checkout ──▶ openctem-ci scan --capability sast
                         │ 1. read the CI environment (repository, branch, commit, PR/MR, fork)
                         │ 2. resolve the target inside the workspace (symlinks followed)
                         │ 3. run the tool (fixed argv, filtered env, private temp dir, timeout);
                         │    on a pull/merge request sast is diff-aware (opengrep --baseline-commit
                         │    at the merge base) and secrets scans only the change's commits
                         │    (betterleaks git --log-opts=<base>..HEAD) when the history is there,
                         │    else a full scan; a scan at the merge base goes up as
                         │    coverage_type: incremental (it lists only what the change added)
                         │ 4. convert its native output to CTIS (ctis/v2/importer)
                         │ 5. scope: one repository asset (canonical form; the scanned image as a
                         │    container_image asset when its digest is known), repository-relative paths;
                         │    sast: the hash of each result's flagged lines (snippetHash/v1)
                         │    sast, iac: the flagged lines and five lines around each location
                         │    secrets: ctis-fp/2 fingerprint over an HMAC-SHA256 of each raw secret
                         │    under the run's key (the importer's SecretKey; no key, no fingerprint)
                         │ 6. redact: mask secrets everywhere, then check every output
                         │ 7. exchange the job's OIDC token for a run token, upload every result
                         │ 8. mark the results the platform says are already decided (suppressed in SARIF, left out of the counts),
                         │    write SARIF / GitLab report / CTIS / status file
                         └ 9. ask the platform gate for the verdict (or the local gate)
```

## Flow of `openctem-ci upload`

```
CI job ── its own scanners ──▶ openctem-ci upload [--gate] reports/trivy.json reports/zap.xml
                                 │ 1. check every file before anything is sent: a regular file, at most
                                 │    50 MiB, at most 50 files, a format ctis/importer detects (a ZIP is
                                 │    checked file by file), not a secret scanner's raw report; SHA-256
                                 │ 2. exchange the job's OIDC token for a run token (as scan)
                                 │ 3. send each file as-is to POST /ci/runs/{id}/results, streamed from
                                 │    disk, with Idempotency-Key = ocu1-SHA-256(run id, file digest)
                                 │ 4. print the receipt per file (new, still detected, resolved, reopened,
                                 │    skipped, failed); a file not stored fails the job (exit 2)
                                 └ 5. --gate: ask the platform gate, counting files not stored as failures
```

The platform converts the file with the same importers as the console, files
code findings on the run's repository and drops (and counts) anything on
another asset; the branch and commit are the run's. The key makes a retried
request, a repeated step or a retried job that joins the same aggregate run
replay the first answer instead of importing again (the platform keeps it
for an hour, scoped to the organization and the run). An upload never
declares coverage, so it never closes findings. User guide:
[upload.md](upload.md).

### Known false positives

A false positive, duplicate, accepted risk or approved exception decided in
OpenCTEM is not shown again:

- The job uploads **every** result. The upload answers with `known`, the
  indexes of the results that already carry a decision. The job:
  - keeps them in its SARIF, each marked with a SARIF suppression (`kind:
    external`, `status: accepted`, justification `Decided in OpenCTEM:
    <decision>`, the rule that covers it and a link when the platform gives
    them). A code host that tracks alerts shows them as dismissed, not as
    fixed, so their history stays;
  - leaves them out of its counts, its local gate and its merge request
    report (that format has no dismissed state);
  - lists them in a collapsed "Hidden by decision" section of the step
    summary (rule, place, decision, link), at most 50 rows;
  - logs how many it left out and why.
  No text the job writes names a person: only the decision, a rule name and
  a link. Rule ids and paths written into the summary are cut and cleaned of
  table, HTML and link syntax; a link is kept only when it is an absolute
  `https` URL without credentials. The CTIS file keeps every result. When the
  upload failed, nothing is known and nothing is marked.
- The platform decides, the job only displays: the gate does not count a
  decided finding whatever the job shows, and a job that hides more than it
  was told changes nothing in the verdict.
- Identity: a SAST result goes up with the hash of the lines it flags, read
  from the checked-out tree through an `os.Root` (never outside it), so the
  platform keys it on its code, not its line. Code inserted above a false
  positive keeps it one; editing the flagged code makes a new finding that is
  judged again.
- Code: a SAST or IaC result goes up with the lines it flags and five lines
  around them, for the finding, its related locations and each data flow
  step, read from the checked-out tree through the same `os.Root`
  (ctis/v2/codesnippet). Semgrep without a login writes "requires login"
  instead of the matched lines; the finding still shows its code. Caps: 20
  flagged lines and 4 KB, 40 lines and 6 KB of context, lines up to 1 KB, files
  up to 16 MB; a binary or over-long line gives no code. Credentials in the
  code and every raw secret of the run are masked; a secret finding is never
  read. Code the tool gave is kept; the lines around it are added only when
  the file holds that code. The key stays the hash of the unmasked lines.
  `OPENCTEM_CODE_SNIPPETS=false` sends only the hash.
- Without the platform (`--no-push`, a fork, an upload failure) nothing is
  hidden: the job cannot know.
- Taint traces: sast runs with `--dataflow-traces`. A taint result goes up with
  the path from the source to the sink (the CTIS `data_flow`: file, line and
  code of each step, paths relative to the repository). The finding page
  shows it, and it never changes the finding's identity. opengrep writes the
  trace; semgrep's open-source engine no longer does, so `ci-semgrep` results
  carry none. The image smoke test scans the fixture with
  `testdata/rules/taint.yaml` and requires a data flow on both of its flows.

### Asynchronous uploads

- A `202` answer to `POST /api/v1/ci/runs/{id}/results` means stored, with
  `upload_id`. The job polls `GET /api/v1/ci/runs/{id}/results/{upload_id}?wait=10`
  with the run token until `status` is `applied` (the answer then carries the
  counts and decided results the `201` body carried) or `failed` (with a fixed
  `error_code`), within `OPENCTEM_UPLOAD_TIMEOUT`. The id is checked as a short
  plain token and the path is built by the job; a location from the reply is
  never followed.
- A poll that cannot finish (timeout, 404, errors after the retries) leaves the
  upload stored with an incomplete list of decided results and zero counts.
- A `201` from an older platform is read as before.
- `POST .../evaluate` may answer `503` with code `INGEST_PENDING` while uploads
  are applied. The job asks again, honouring `Retry-After` (each wait capped at
  30s), until `OPENCTEM_GATE_WAIT` is used up.

### A busy platform

- Busy is 429, 503 with `Retry-After`, or 503 `INGEST_PENDING`. Any other 5xx,
  and no connection, are an outage as before (`OPENCTEM_RETRIES`).
- Two answers are faults although they carry `Retry-After`:
  `CI_ISSUER_UNAVAILABLE` (the CI provider's token cannot be verified) and
  `SERVICE_UNAVAILABLE` with `CI uploads are not available right now`. They
  take the outage path, and the log says which of the two it was.
- A busy answer to the sign-in, an upload, an upload poll or the verdict is
  waited out as `Retry-After` says (at most 2 minutes per wait; without it, the
  retry backoff) and does not use up a retry. All of one process's requests
  share one budget, `OPENCTEM_GATE_WAIT`, which counts the waits and the busy
  requests.
  The log says so at the first wait and about once a minute after, so a job
  stopped by its own time limit still shows that it was not judged yet.
- With `OPENCTEM_GATE_WAIT=0` nothing is waited for: a busy answer is repeated
  `OPENCTEM_RETRIES` times like any transient failure, then the job gives up.
- The run token is renewed as usual. The identity token of the sign-in is
  renewed on GitHub and Azure DevOps when it would expire during a wait; other
  providers give a job one token, so the job stops waiting instead of sending
  an expired one (the token's `exp` is read, not verified, only for this).
- When the job stops waiting, the change is not judged: the log says `Not
  judged yet: OpenCTEM is busy` and never that the job passed. Exit codes are
  those of an outage. A job that was busy at sign-in does not know the
  organization's gate policy.

### Large reports

- **A 2xx reply means stored.** The upload reply is read as a stream, up to
  8 MiB plus 1 KiB per finding of the request (at most 256 MiB). The counts
  and the decided results are kept one at a time; an index outside the
  request, or a repeated one, is dropped. A reply that is cut off, too long
  or not JSON leaves only the list of decided results incomplete (the job
  says so and shows those results). It never turns a stored report into a
  failed upload.
- **Decided results come in the upload reply, never in pages.** The platform
  lists them in the reply and sets `known_truncated: true` when it cut the
  list short; the job has no second request for the rest. A list cut short
  (the flag, or a `known_next` cursor from a platform that pages) leaves the
  decided results incomplete: the job says so, and the upload stays stored.
- **Parts.** A report over 24 MiB of JSON or 10 000 findings goes up in
  parts. Each part is a complete report with the metadata, tool and assets,
  and a share of the findings. The first part also carries the
  dependencies, relationships and endpoints. Findings are keyed by
  fingerprint, so the parts add up to the report on any platform version.
  Each request is gzip-compressed (the platform takes 50 MB decompressed). A
  part refused with 413 is sent again in halves. One report becomes at most
  64 requests; a run takes 200 reports.
- A failed part fails the upload. In aggregate mode the gate job uploads the
  whole report again from the job's artifact (repeating stored parts is
  harmless).

Exit codes: `0` pass (or no gate asked), `1` the gate failed, `2` the scan
cannot be trusted (tool, parse, upload, redaction or configuration error).
A broken scan never exits 0.

## Capabilities

Users choose capabilities, never images or tools. The one mapping is
`internal/capability/capability.go`; its ids are the platform capability
taxonomy ids (`github.com/openctemio/contract/capability`), checked by a test.

| Name | Capability id | Tool | Image | GitLab report |
|---|---|---|---|---|
| `sast` | `sast.code@1` | opengrep (semgrep in `ci-semgrep`) | `ghcr.io/openctemio/ci-opengrep` | `sast` |
| `sca` | `sca.deps@1` | trivy (`fs`, vulnerabilities, `--list-all-pkgs`) | `ghcr.io/openctemio/ci-trivy` | `dependency_scanning` |
| `secrets` | `secrets.code@1` | betterleaks | `ghcr.io/openctemio/ci-betterleaks` | `secret_detection` |
| `iac` | `iac.misconfig@1` | trivy (`config`) | `ghcr.io/openctemio/ci-trivy` | `sast` |
| `container` | `container.image@1` | trivy (`image`) | `ghcr.io/openctemio/ci-trivy` | `container_scanning` |

An `sca` finding says whether its dependency is direct
(`vulnerability.is_direct`) and how it is brought in
(`vulnerability.dependency_path`: package ids from the project or the direct
dependency to the vulnerable package, at most 32), with the package's PURL and,
as its location, the lockfile and the package's lines in it where trivy
reports them (`package-lock.json` does; `poetry.lock` gives the file only). trivy lists every
package of the lockfiles for this (`--list-all-pkgs`); the uploaded report's
`dependencies` keep only the packages a finding names, the packages on the
findings' paths and the project entries, at most 10 000, with `depends_on`
limited to kept packages. The report's size follows the findings, not the
dependency tree; a full package inventory (SBOM) is not what `sca` uploads.

A `container` report names the scanned image as a `container_image` asset whose
value is the canonical form `<registry>/<repository>@sha256:<digest>` (Docker Hub
names expanded to `docker.io/library/...`), and files its findings on it, so the
platform can relate the repository to the workloads running that exact image. The
digest comes from the registry digest trivy reports, else from the reference given
to `--image`. A tag alone names no one image: without a digest the report has no
image asset and the findings stay on the repository asset. The image's operating
system is a typed technology of the image asset.

`all` selects every repository capability (`container` needs `--image` and is
never implied). `ghcr.io/openctemio/ci` carries every tool.

## Identity: OIDC only

A job proves who it is with its CI provider's OIDC token (GitHub Actions
`id-token: write`; GitLab `id_tokens` with the trust configuration's
audience, default `openctem:tenant:<tenant id>`; Azure Pipelines from
`System.OidcRequestUri`; Bitbucket `BITBUCKET_STEP_OIDC_TOKEN`; CircleCI and
Jenkins a token minted or bound into `OPENCTEM_ID_TOKEN`, see
[other-ci.md](other-ci.md)). `openctem-ci` exchanges it
at `POST /api/v1/ci/oidc/exchange` for a run token (`octci_`, at most 15
minutes) bound to one run on one repository. No API key is stored in CI.

- The run token stays inside `internal/platform`: never printed, logged or
  part of an error; `String()` redacts it.
- The platform URL must be https (plain http only for localhost); redirects
  are not followed, so the bearer cannot be sent to another host.
- The repository, branch and commit of a run come from the verified token
  on the platform, not from the report.
- Where the token signs no commit (CircleCI, Jenkins without a `sha`
  claim) or no repository name (Bitbucket), the exchange carries the job's
  own value; the platform uses it only then and marks it.
- GitHub and Azure mint a token on request, so a long job renews its run
  token with a fresh one. Elsewhere the job holds one token: once its run
  token nearly expires, the same token is exchanged again, which the
  platform answers with the same run only (at most five times per token).
- **One exchange per job.** The first `openctem-ci` step of a job stores the
  run token in the job's temp dir (`RUNNER_TEMP` on GitHub,
  `AGENT_TEMPDIRECTORY` on Azure, else `TMPDIR` or `/tmp`), in
  `openctem-ci-<uid>/<hash>.json`: directory 0700, file 0600, both owned by
  the user, never inside the job's workspace (artifacts and caches are taken
  from there). Later steps of the same job (a scan per capability, then the
  gate) reuse it until 30 seconds before it expires, so a job opens one run
  however many steps it has. The name hashes the API URL, tenant, provider,
  aggregate mode, the job id and, where the job holds one OIDC token, that
  token's digest: another job or another token never matches. The file holds
  the run id, run token, expiry, run details and secret hashing key, never
  the OIDC token; anything not private to the user (symlink, other owner,
  wider mode) is ignored. It is removed when the run gets its verdict, when
  the platform refuses the token (the step then exchanges its own) and when
  found expired; the runner removes the temp dir with the job.
  `OPENCTEM_TOKEN_CACHE=off` turns it off.
- A CI system without OIDC runs in scan-only mode: SARIF, reports and the
  local gate, no upload.
- A job that sets `OPENCTEM_TENANT_ID` and cannot report (no OIDC token, no
  API URL) fails closed: `scan` and `gate` exit 2 with the fix, and the status
  file records `not uploaded` and why. A fork is not a misconfiguration and
  stays scan-only. `--no-push` or `OPENCTEM_ENFORCE=false` is the explicit
  opt-out.

## Aggregate run

A pipeline that runs several capability jobs in parallel reports into one
platform run: each job calls `scan --aggregate`, and a final job calls
`gate`. The exchange carries `aggregate: true`; the platform finds or opens
the run shared by every job of the same pipeline run (same pipeline,
commit and attempt) and gives each job its own token for it. Only `gate`
asks for the verdict, on everything the jobs uploaded.

Scan jobs hand a status file (`<capability>.status.json`: ok, pushed, counts
per severity, no finding text) to the gate job as a CI artifact. A
capability that is expected but missing, failed or not uploaded counts as a
scan failure, and any scan failure fails the gate (fail closed).

Each status file also says whether the results reached OpenCTEM and why not,
as fixed words (never free text):

| Field | Values |
|---|---|
| `upload` | `uploaded`; `not_uploaded` (the job should have reported); `skipped` (the job does not report) |
| `upload_reason` | `http_<status>`, `refused`, `timeout`, `network`, `scan_failed`, `no_oidc`, `not_configured` (not uploaded); `no_tenant`, `no_push`, `fork`, and `no_oidc` with `OPENCTEM_ENFORCE=false` (skipped) |
| `error_class` | for a failed scan: `scan_failed`, `timeout`, `redaction_failed`, `cache_in_checkout`, `tool_missing` (the capability's tool is not installed on the runner), `no_oidc`, `not_configured` |
| `partial` | the tool failed after writing a report, and what it found was uploaded marked partial |

The verdict request (`gate`, or a job that is its own gate) carries
`capabilities: [{name, tool, state, reason}]` beside `scan_failures`. The
state is `uploaded`, `partial`, `failed`, `not_uploaded` or `missing`. The run
can show each capability with it, and `scan_failures` remains what fails the
gate. A platform that does not read `capabilities` ignores them. The gate
sends only a plain tool name from a status file, else the capability's
default tool.

A tool that crashes or times out is a failed capability, never a clean
one. It uploads nothing, unless the tool had written a report. Then what it
found goes up marked partial: `coverage_type: partial`, so the platform never
resolves anything from it, and `metadata.targets` names the repository (or image)
with state `failed` and class `tool_error` (`timeout` for a timeout). Those
results go through the same redaction and keyed-hash steps first. The job
still exits 2, and the gate still counts the capability as failed. Partial
results are not written to the job's SARIF or merge request report.

A scan job whose upload fails never fails the pipeline on that alone: with
`--aggregate`, `--on-upload-error` defaults to `warn`. The job writes its
local reports as always, prints a loud warning, records `pushed: false` in
its status file and keeps its CTIS report beside it
(`<capability>.pending.ctis.json`, already checked for raw secrets, the same
content as the SARIF report). The gate job uploads every pending report with
its own token into the same aggregate run before it asks for the verdict;
only a report that still cannot be uploaded counts as not uploaded.

An outage of OpenCTEM never fails the build by default. An outage is no
connection (refused, reset, a time limit, a resolver that does not answer)
or an answer of 408, 429 or 5xx after the retries (for a busy answer, [after the wait](#a-busy-platform)). Then a job that is its own
gate (no `--aggregate`) passes with `THE RESULTS WERE NOT UPLOADED: OpenCTEM
could not be reached`, and the gate job passes with `THE VERDICT IS NOT
KNOWN`; with `--fail-on` the local gate decides on the job's own results
instead. A capability whose scan failed or never reported still fails the
gate: that is not an outage. Every other error fails the job (exit 2): a
refused token, a request the platform rejects, a certificate the job does not
trust (the log names `SSL_CERT_FILE`), a host name that does not exist.
`--on-upload-error fail` (`OPENCTEM_ON_UPLOAD_ERROR=fail`) makes an outage fail
the job as well, for pipelines that must not pass unjudged; `warn` makes every
upload error a warning. The organization's gate policy can decide the same: the
exchange then answers `fail_on_outage: true`, and an outage after it fails the
job (exit 2) whatever the pipeline sets. The scan jobs of a shared run pass the
setting on in their status file, so the gate job knows it when it cannot sign
in; the file can only make the gate stricter. It comes from the pipeline, so
whoever can change the pipeline can also remove it: the setting protects against
an outage, not against the owner of the pipeline. The gate reads a pending report
only under its fixed name beside its status file, as a plain file of at most
32 MiB; the platform refuses a report about another repository, so the
report adds nothing the scan job's own token could not upload.

A platform that does not answer `aggregate: true` is refused
(`ErrNoAggregate`): otherwise the gate job would judge an empty run and pass.

## Threat model

| Threat | Control |
|---|---|
| A fork pull/merge request exfiltrates the platform credential or uploads forged results | A fork is detected from the event (GitHub: head repository differs or is a fork; GitLab: source project differs) and never uploads or uses a credential; GitHub gives forks no OIDC token; the platform trust refuses forks by default |
| A long-lived key leaks from CI settings or logs | No key exists: OIDC per job, short-lived run token, never printed |
| A scanned repository runs code through the tool's environment | The tool gets an allow-listed environment (no OIDC request token, ID token, job token, platform or API key); the tool is resolved only from absolute PATH entries |
| A raw secret reaches the platform, an artifact or the log | Each secret goes up only as `HMAC-SHA256` of its raw value under the key the exchange hands the run (per organization and repository; the importer builds the CTIS 2.0 `ctis-fp/2` fingerprint from the HMAC digest, and a report without the key carries no secret fingerprint), so the platform keys the finding on the secret without seeing it. Secret scanner output goes to a private 0700 temp dir, removed after the run; every finding is masked (`ctis.RedactSecretFinding` with the raw values); every output is checked for the raw values before it is written or sent, and the run stops instead (`ErrSecretInOutput`); SARIF and GitLab reports carry no snippet; the secret scanner is never run with `--verbose` |
| A report names another repository or a path outside the checkout | The target must resolve inside the workspace; the report keeps one repository asset; paths outside the repository are cleared; the platform re-validates (`ScopeReport`) |
| Hostile tool output (huge, deep, malformed) | Bounded reads (512 MB), `ctis/importer` limits; a parse error is a scan failure. The sca package graph is walked with a bounded search (cycles end, at most 32 path entries) and the uploaded dependencies are capped at 10 000 |
| Platform or scanner text forges CI log lines | Control characters and `::` workflow-command prefixes are removed before printing |
| A pull request changes scanner configuration committed in the tree to hide its own findings (a `trivy.yaml` severity threshold, a `.trivyignore`, a `.gitleaks.toml` allowlist, a `.betterleaksignore`) | Those files are not read: trivy, betterleaks and the image scan start in an empty private directory, never in the checkout, and get an empty configuration, ignore file and secret rules of the run; betterleaks uses its built-in rules (unless the pipeline sets `BETTERLEAKS_CONFIG*`). It also looks for an ignore file in what it scans and no flag turns that off, so files are scanned through a link with a random name, which no ignore entry can match, and commits are read from `.git` with `--text` (a `.gitattributes` entry hides nothing) and merge commits included. Each run first scans a made-up secret with ignore files that name it, and fails when that secret is not found. The log, the step summary, the CTIS report (`metadata.properties.unused_config`) and the gate name the files that were not used; configuration comes from the pipeline, exceptions are requested in `.openctem.yml` and approved in OpenCTEM. SAST runs with `--disable-nosem` and `--x-ignore-semgrepignore-files`: results under an inline ignore comment are reported (marked as in-source claims) and `.semgrepignore` patterns are sent as claims; OpenCTEM turns a default-branch run's claims into pending requests, and the gate counts the results until one is approved |
| A pull request makes a scanner send credentials or the scan to a host of its own (a `trivy.yaml` with a server or a database repository), or write its report over another file | The configuration of the tree is not read (above). Each tool gets only the variables on its own list; trivy never gets `TRIVY_TOKEN`, `TRIVY_SERVER` or an output path, and the log names the `TRIVY_*` variables it does not get. The registry login (`TRIVY_USERNAME`, `TRIVY_PASSWORD`, `TRIVY_REGISTRY_TOKEN` or the job's docker login) is written to a private docker configuration for the registry of the scanned image and for the registries the pipeline named in `TRIVY_DB_REPOSITORY`, `TRIVY_JAVA_DB_REPOSITORY` and `TRIVY_CHECKS_BUNDLE_REPOSITORY`, and for no other host |
| A pull request commits a trivy cache directory (a database whose metadata says "fresh", or a checks bundle) so that sca, iac and container scans use it and find nothing | trivy's cache lives outside the checkout (the image's `/home/openctem/.cache/trivy`; the GitLab templates no longer cache it in the tree and no longer skip a fixed directory). `openctem-ci` refuses to run trivy when the effective cache directory (`TRIVY_CACHE_DIR`, `$XDG_CACHE_HOME/trivy`, `$HOME/.cache/trivy`, symbolic links resolved) is inside the checkout: the scan fails with exit 2 and nothing is uploaded, so the run fails rather than looking clean |
| `upload` sends a secret scanner's report, and every raw secret with it | gitleaks and betterleaks reports (and ZIPs holding one) are refused before anything is sent; secrets go up only through `scan --capability secrets` |
| `upload` imports one report twice after a lost answer or a job retry | Each file carries `Idempotency-Key` from the run id and the file's SHA-256; the platform replays the first answer, refuses the key with another body (422) and answers 409 with `Retry-After` while the first request runs |
| `upload` closes findings a partial report did not list | It never declares coverage; a CI upload never closes findings |
| `upload` exhausts the runner's memory or the platform's limits | Size (50 MiB) and count (50) checked before anything is sent; the file is streamed with its length; the reply is read up to 1 MiB |
| Option injection through user input | Fixed argument lists, no shell; image references and sast rules that start with `-` are refused |
| A broken scan turns the pipeline green | Every failure exits 2 and is recorded as a scan failure on the run; the gate job counts missing statuses |

## Local gate

`--fail-on <severity>` is the offline fallback: it decides only when the
platform's verdict is unavailable (scan-only mode, platform unreachable).
Unknown severities block, and a finding that is actively exploited (KEV) or
has a known exploit blocks below the threshold.

## Dependencies

Only `github.com/openctemio/ctis` (CTIS types, importers, redaction,
capability taxonomy), pinned to a commit on its `main` branch
(`.github/scripts/check-deps-on-main.sh`).
