# Troubleshooting

What a job log says when reporting to OpenCTEM fails, and what to change.
The local reports (SARIF, GitLab report, status file) are written in every
case.

## No OIDC token

`OPENCTEM_TENANT_ID is set but this job has no OIDC token` (exit 2): the job
is configured to report but cannot. It fails instead of passing as a scan
only, so a pipeline never turns green while nothing reached OpenCTEM.

- GitHub Actions: `permissions: id-token: write` on the job.
- GitLab CI: `id_tokens: OPENCTEM_ID_TOKEN: aud: <audience>` on the job (the
  templates set it).
- Azure Pipelines: map `SYSTEM_ACCESSTOKEN: $(System.AccessToken)`.
- Bitbucket: `oidc: true` on the step.
- CircleCI, Jenkins: put the job's token in `OPENCTEM_ID_TOKEN`
  ([other-ci.md](other-ci.md)).

A fork pull request never gets a token and runs as a scan only without this
error. To run a job as a scan only on purpose, unset `OPENCTEM_TENANT_ID`,
pass `--no-push`, or set `OPENCTEM_ENFORCE=false` (`enforce: false` in the
GitHub action). A missing `OPENCTEM_API_URL` fails the same way. The status
file records `upload: not_uploaded` with `upload_reason: no_oidc`.

## A tool is not installed

`trivy is not installed (not found on PATH); use the ghcr.io/openctemio/ci-trivy
image` (exit 2): the job runs `openctem-ci` in an image without the
capability's tool, for example a sca job on the `ci-betterleaks` image, or a
custom image that left a tool out. The scan fails; it is never skipped as if
it were clean. The status file and the verdict request record the capability
as `failed` with the reason `tool_missing`, and OpenCTEM shows the pipeline
as Degraded with that reason. Run each capability on its own image (see
[images.md](images.md)), or install the tool in your image. Only absolute
`PATH` entries are searched.

## trivy cache inside the checkout

`the trivy cache directory is inside the checkout` (exit 2): `TRIVY_CACHE_DIR`
(or `$XDG_CACHE_HOME/trivy`, or `$HOME/.cache/trivy`) points into the scanned
tree. A cache there can be committed by the change under review and would be
trusted as trivy's database, so sca, iac and container scans refuse it.
Remove the variable to use the image's cache directory, or point it outside
the checkout. A pipeline copied from an earlier GitLab template sets
`TRIVY_CACHE_DIR: $CI_PROJECT_DIR/.openctem-trivy-cache` and a `cache:` for it:
drop both ([gitlab.md](gitlab.md#cache)).

## Large reports

A report over 24 MiB or 10 000 findings goes up in parts (`the report was
large and went up in N parts`). `OpenCTEM stored the report, but its full list
of already-decided results could not be read` is a warning, not a failure:
the platform has the results and its verdict is unaffected; the job's own
output may still show some results that are already decided.

## The token exchange

The platform answers a refused token with `401` and a code.

| Code | Meaning | Fix |
|---|---|---|
| `CI_TOKEN_NOT_TRUSTED` | No trust configuration of the organization admitted the token. The reason is not told to the job: on a shared issuer anyone can mint a token, so the configuration is not shown to them | Check `OPENCTEM_TENANT_ID`, that the job's `id_tokens` audience is `openctem:tenant:<that id>` (GitHub: the action sets it), and that a trust configuration admits this issuer, project or repository and ref. An administrator sees the exact rule in **CI/CD > Trust and gate > Recent refused pipelines** and in the audit log (`ci_run.token_refused`) |
| `CI_TOKEN_REPLAY_LIMIT` | The job's token was already exchanged five times (the message gives the first time and the run) | Rerun the job: it gets a new token |
| `CI_TOKEN_REPLAY_RUN_CLOSED` | The token's run already has its verdict, ended or is older than six hours | Rerun the pipeline |
| `CI_TOKEN_REPLAY` | A different token under a token id already used, or a token presented to another organization | Audited at high severity; check who else uses the token |
| `CI_TOKEN_RUN_MISMATCH` | The token asked to continue a run it does not belong to | Do not share run ids between pipelines |
| `CI_TOKEN_PIPELINE_RATE` | The pipeline started 300 or more runs in the last hour | Wait and rerun |
| `CI_TOKEN_PIPELINE_CAP` | The organization or the trust configuration has the most CI pipelines it may have | An administrator retires an unused pipeline |
| `CI_TOKEN_PIPELINE_IDENTITY` | The token carries no repository or project id, or no usable workflow path | Use a provider token that carries them (see [other-ci.md](other-ci.md)) |
| `CI_TOKEN_REPOSITORY_BINDING` | The repository name already reports under another repository id | An administrator retires the old pipeline |
| `CI_TOKEN_OWNER_ID_MISMATCH` | The group or organization name is pinned to another id | An administrator updates the trust configuration |
| `CI_TOKEN_LEGACY_AUDIENCE` | The pipeline already moved to `openctem:tenant:<id>` | Set that audience |
| `RUNNER_OUTDATED` (403) | The pinned `openctemio/ci` release is older than the platform accepts | Change the pin to the release the message names |
| `the platform does not support aggregate runs` | The platform is older than aggregate runs | Update OpenCTEM, or drop `--aggregate` |

`the gitlab OIDC token was already exchanged` comes from openctem-ci v0.3.0
and older: the first exchange of the job failed and the CLI hid why. Update
the pinned release; the log then shows the reason above.

## One run per job

Every `openctem-ci` step of one job shares one run token (stored, private
to the job's user, in the job's temp dir, never in the workspace; see
[architecture](architecture.md)). A job therefore opens one run however
many steps it has. `OPENCTEM_TOKEN_CACHE=off` turns this off.

## Uploads

A failed upload is retried (network errors, 5xx; a [busy platform](#openctem-is-busy) is waited for).
When it still fails:

- a scan job with `--aggregate` passes with `THE RESULTS WERE NOT UPLOADED`
  in its log, and the `gate` job uploads its kept report with its own token
  (`Uploaded the <capability> results its job could not upload`);
- a job that is its own gate passes when OpenCTEM is down (no connection,
  a timeout, 408, 429 or 5xx): `THE RESULTS WERE NOT UPLOADED: OpenCTEM could
  not be reached` (`--fail-on` decides instead when it is set); any other
  upload error fails it (exit 2) unless `--fail-on` lets the local gate
  decide, or `--on-upload-error warn` is set.

## OpenCTEM is down

An outage of OpenCTEM never fails the build by default. The scan jobs keep
their reports, and the job log says `THE RESULTS WERE NOT UPLOADED: OpenCTEM
could not be reached` (a job that is its own gate) or `THE VERDICT IS NOT
KNOWN: an OpenCTEM outage does not fail the build` (the gate job). With
`OPENCTEM_FAIL_ON` set, the local gate decides on the job's own results. A
scan that failed or never reported still fails the gate (exit 2).

Only a request to OpenCTEM that got no answer, or an answer of 408, 429 or
5xx, is an outage. From the runner a refused connection looks the same as a
platform that is down, so a blocked egress or a wrong port in
`OPENCTEM_API_URL` also passes with the warning: the log names the address.
A rate limit (429) that outlasts the wait does not fail the build either ([below](#openctem-is-busy)). An answer that is not OpenCTEM's (a
body that does not decode), a TLS alert, a host name that does not exist,
and a failure of the CI provider's own token endpoint fail the job.

To fail the pipeline when OpenCTEM cannot judge it (a protected branch that
must never pass unjudged), set `OPENCTEM_ON_UPLOAD_ERROR: fail`.

`OpenCTEM could not be reached, so this change was not judged` (exit 2): your
organization's gate policy has **Fail the job when the platform cannot be
reached** turned on. OpenCTEM tells the job when it signs in, so an outage after
that fails the job, whatever `OPENCTEM_ON_UPLOAD_ERROR` and `OPENCTEM_FAIL_ON`
say. In a pipeline with a `gate` job, the scan jobs keep their reports and the
`gate` job fails if OpenCTEM is still down. Run the job again when OpenCTEM
answers; an administrator can change the setting. A job that gets no answer when
it signs in does not know the setting and follows the pipeline's own settings.
Exit code 1 always means findings that block, 2 that the result cannot be
trusted.

## OpenCTEM is busy

`Not judged yet: OpenCTEM is busy`: OpenCTEM kept answering 429 or 503 with
`Retry-After` until the job stopped waiting (`OPENCTEM_GATE_WAIT`, default
10 minutes; or, outside GitHub and Azure DevOps, until the job's identity
token would have expired). The change has no verdict. By default the job does
not fail for it (exit 0; findings over `OPENCTEM_FAIL_ON` still exit 1); with
`OPENCTEM_ON_UPLOAD_ERROR: fail`, or the gate policy above, it exits 2. Run
the job again later, or raise `OPENCTEM_GATE_WAIT` (and the CI job's own time
limit).

A message that says OpenCTEM `cannot verify the CI provider's token` or `is not
accepting CI uploads` is a fault, not a busy platform: it is not waited for and
is handled as an outage. Tell your OpenCTEM administrator.

### Job time limits

A job that waits runs longer, up to `OPENCTEM_GATE_WAIT` (10 minutes) more for
each `openctem-ci` process. A job stopped by its own time limit is reported by
the CI system as failed or cancelled, and its log already says that it was
waiting. The reusable GitHub workflow and the pipelines in
[`examples/`](../examples/) leave room for the default. Check these limits
yourself:

- GitLab CI: the templates set none, so the project's job timeout applies (1
  hour by default).
- GitHub, your own job with several capabilities: each capability waits on its
  own, so leave room in `timeout-minutes` for each.
- CircleCI: the plan's maximum job run time, and `no_output_timeout` (10
  minutes by default; a waiting job writes a line every few minutes at most).
- Jenkins, Azure Pipelines and Bitbucket: a pipeline you wrote keeps its own
  limit.

## Untrusted certificate

`the job does not trust OpenCTEM's TLS certificate` (exit 2): OpenCTEM, or a
TLS inspecting proxy in front of it, uses a certificate from a private CA.
Set `SSL_CERT_FILE` to a PEM bundle holding that CA and the public roots, as
a CI/CD variable ([gitlab.md](gitlab.md#self-hosted-runners-proxy-and-private-ca),
[github.md](github.md#self-hosted-runners-proxy-and-private-ca)). This is not an
outage: the job fails until it is fixed.

## Upload

- `unknown format` (exit 2): `openctem-ci upload` reads only the formats of
  the importers (the message lists them). A CTIS report goes up with
  `openctem-ci scan`.
- `the file is sarif, not trivy (--format)` (exit 2): `--format` names the
  format every file must have; drop it to detect each file.
- `larger than the 50.0 MiB the platform accepts per file` (exit 2): split
  the report (one file per target or per scan).
- `holds the raw value of every secret` (exit 2): secret scanner reports are
  not uploaded; run `openctem-ci scan --capability secrets`.
- `already uploaded to this run` in the receipt: the same file reached the
  same run before; the platform answered from the first import.
- Status 422 `IDEMPOTENCY_KEY_REUSED`: another body was sent with a key
  already used in this run; `openctem-ci` derives the key from the file's
  content, so this means the file changed while it was being sent.

Details: [upload.md](upload.md).
