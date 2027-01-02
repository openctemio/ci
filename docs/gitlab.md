# GitLab CI

Templates in `gitlab/templates/`:

| Template | Jobs |
|---|---|
| `all.yml` | `openctem-sast`, `openctem-sca`, `openctem-secrets`, `openctem-iac` in parallel, reported into one OpenCTEM run, and `openctem-gate` (stage `.post`) judging them once |
| `sast.yml`, `sca.yml`, `secrets.yml`, `iac.yml` | one job each, judged on its own |
| `container.yml` | `openctem-container`: scans `$OPENCTEM_SCAN_IMAGE` (runs only when it is set) |

## Use

```yaml
include:
  - remote: https://raw.githubusercontent.com/openctemio/ci/v0.8.0/gitlab/templates/all.yml

variables:
  OPENCTEM_API_URL: https://openctem.example.com
  OPENCTEM_TENANT_ID: <organization id>
```

Pin the include to a release tag (or a commit), never `main`. The templates
are self-contained files, so they can also be copied into a project or
mirrored to a GitLab project for the CI/CD Catalog.

**Updating.** Change the tag in the `include` line (and nothing else) to the
new release. A copied template is updated by copying the file of the new
release tag again: its image references read
`ghcr.io/openctemio/<image>:vX.Y.Z@sha256:...`, and `openctem-ci version` in
the job log prints that release. A copy whose images read `:edge@sha256:...`
predates this and runs a build of `main`; replace it.

| Variable | Meaning |
|---|---|
| `OPENCTEM_API_URL`, `OPENCTEM_TENANT_ID` | report to OpenCTEM (OIDC; no stored key) |
| `OPENCTEM_FAIL_ON` | local gate threshold when the platform gate cannot decide |
| `OPENCTEM_SCAN_ARGS` | extra `openctem-ci scan` flags, e.g. `--target services/api` or `--sast-rules p/golang` |
| `OPENCTEM_CODE_SNIPPETS` | `"false"` sends SAST and IaC results without their code (only the hash of the flagged lines); by default the code is sent. GitLab passes the variable to the job's container as it is |
| `OPENCTEM_SCAN_IMAGE` | image to scan (`container.yml`) |
| `OPENCTEM_ENFORCE` | `"false"` lets a job without its ID token run as a scan only; by default a job that sets `OPENCTEM_TENANT_ID` and has no `id_tokens` token fails with the fix |
| `OPENCTEM_DISABLED` | `"true"` turns every job off |
| `OPENCTEM_CAPABILITIES` | (`all.yml`) the capabilities `openctem-gate` requires, default `sast,sca,secrets,iac`; to leave one out, turn its job off and drop it here |

## What GitLab shows

Each job writes the GitLab security report of its capability
(`artifacts:reports`: `sast`, `dependency_scanning`, `secret_detection`,
`container_scanning`; infrastructure as code as `sast`), schema 15.2.5, so
findings appear in the merge request security widget and the pipeline
security tab. A SARIF file and the job status are kept as artifacts.

## Identity

Each job requests an ID token with `id_tokens: OPENCTEM_ID_TOKEN` and the
audience `openctem:tenant:$OPENCTEM_TENANT_ID`, and `openctem-ci` exchanges it
once for a run token of at most 15 minutes. Add a GitLab trust configuration
in OpenCTEM (**CI/CD > Trust and gate**) for your GitLab issuer.
A merge request from a fork never uploads (the job scans only).

## Leaving a capability out of `all.yml`

Turn the job off and drop the capability from `OPENCTEM_CAPABILITIES`:

```yaml
variables:
  OPENCTEM_CAPABILITIES: "sast,sca,secrets"
openctem-iac:
  rules:
    - when: never
```

`openctem-gate` needs each scan job only when it is in the pipeline. A job
that is turned off but still listed fails the gate as `missing` (exit 2): a
capability never drops out silently. OpenCTEM can also require a capability
per repository (`missing_capability`).

## Rules

The jobs run in merge request pipelines and in branch pipelines, and not
twice for a branch with an open merge request.

## Tag pipelines

The jobs do not run in tag pipelines unless you ask: a tag usually points at
a commit the default branch pipeline already scanned, and existing release
pipelines should not gain jobs on an upgrade. To scan tags, set:

```yaml
variables:
  OPENCTEM_SCAN_TAGS: "true"
```

A tag pipeline then runs every job of the template:

- It scans in full: there is no merge request to compare with, and the
  secrets job scans the checked-out files.
- OpenCTEM records it as a run on the tag, not on a branch, and judges what
  is new against the default branch: a finding counts as new when it is not
  open there (and, with a gate baseline, not in the baseline). If the default
  branch was never scanned, every finding counts as new.
- Its report never closes a finding and never records a gate baseline: it
  is sent as partial coverage.
- The trust configuration must admit the tag (`refs/tags/v*`, or leave
  **Branches and tags** empty).

## Diff-aware sast

In a merge request pipeline `openctem-sast` reports only findings new since
the merge base (`CI_MERGE_REQUEST_DIFF_BASE_SHA`), and `openctem-secrets`
scans only the merge request's commits. The commit must be in the clone:
raise `GIT_DEPTH` on the job (or `0`) for long-lived branches; otherwise the
job scans in full and says so. `OPENCTEM_DIFF: "off"` always scans in full.

A merged results pipeline (and a merge train) checks out the merge of the
source branch into the target, not the source branch. There the jobs compare
with what that merge commit merges into (its first parent: the target tip,
or the train before this merge request), so findings the target branch
gained after the branch forked are not reported as new in the merge request.

## Scheduled scan of the whole history

A secret that was committed and later removed from the files is still in the
repository's history, and in every clone of it. Merge requests scan only
their own commits and branch pipelines scan the checked-out files, so an old
leak is never seen. Add a pipeline schedule (**Build > Pipeline schedules**)
on the default branch with these variables:

| Variable | Value |
|---|---|
| `OPENCTEM_SECRETS_HISTORY` | `all` |
| `GIT_DEPTH` | `0` (the full clone; a shallow clone is scanned with a warning, and only its commits are covered) |

The schedule runs the template's jobs as on any push to the default branch,
and `openctem-secrets` scans every commit reachable from it. OpenCTEM records
the run as a full scan of the default branch, not a diff. A secret found only
in an old commit is a finding like any other: rotate it, then close it. A
later scan of the files that no longer sees it marks it as not observed; it
is never closed for that.

- The trust configuration must admit the `schedule` pipeline source (leave
  **Events** empty, or add it).
- A busy OpenCTEM is waited for ([job time limits](troubleshooting.md#job-time-limits)).
- A large history takes longer: raise the job timeout, and pass
  `OPENCTEM_SCAN_ARGS: "--timeout 2h"` for the tool's own limit.
- To report without marking the scheduled pipeline red, set
  `allow_failure: { exit_codes: [1] }` on the gate job (see [Rollout](#rollout)).
- Raw secret values never leave the job: the results are masked and keyed as
  in every other scan.

## Cache

trivy keeps its vulnerability database in the image's cache directory
(`/home/openctem/.cache/trivy`), outside the checkout, and downloads it in
each job. The templates do not use a GitLab `cache:` for it: GitLab caches
only paths inside the project directory, and a cache directory in the tree
can be committed by the change under review. A committed directory holding a
database whose metadata says "fresh" would be trusted by trivy and decide
what sca, iac and container scans find. `openctem-ci` refuses to run trivy
with a cache directory (`TRIVY_CACHE_DIR`, else `$XDG_CACHE_HOME/trivy`, else
`$HOME/.cache/trivy`) inside the checkout, and the scan fails with exit 2.

To keep the database between jobs on a self-hosted runner, mount a runner
volume outside the builds directory (for example `volumes = ["/cache"]` in
the runner's `config.toml`) and set `TRIVY_CACHE_DIR: /cache/trivy` on the
trivy jobs. A pipeline copied from an earlier template that sets
`TRIVY_CACHE_DIR: $CI_PROJECT_DIR/.openctem-trivy-cache` must drop it.

There is no cache key to choose: the volume is one directory per runner,
shared by the trivy jobs on it, and trivy downloads a newer database itself
when the one there is due for an update. On shared runners without a
persistent volume (GitLab.com), the database is downloaded in each job. For
runners without internet, mirror it instead ([Air-gapped
runners](#air-gapped-runners)).

## Rollout

Exit codes: 0 pass, 1 the gate failed, 2 a scan cannot be trusted. To report
without blocking while findings are triaged, set on the job (or on
`openctem-gate` with `all.yml`):

```yaml
openctem-gate:
  allow_failure:
    exit_codes: [1]
```

## Tested

`scripts/gitlab-local-test.sh` runs `all.yml` as a pipeline with
gitlab-ci-local on `testdata/fixture` and validates every report against the
published schemas; the Self-test workflow runs it on every change.

## Self-hosted runners: proxy and private CA

GitLab passes CI/CD variables into the job container, so set the proxy
and CA as variables (project, group or the runner's `environment`):

```yaml
variables:
  HTTPS_PROXY: http://proxy.corp.example:3128
  NO_PROXY: .corp.example
  SSL_CERT_FILE: $CI_PROJECT_DIR/.ci/ca-bundle.pem      # every CA the scan must trust, public roots included
  REQUESTS_CA_BUNDLE: $CI_PROJECT_DIR/.ci/ca-bundle.pem # the same file, for the sast engine
```

`openctem-ci` passes these to the scanners (and nothing else of the job's
environment) and uses them for the upload to OpenCTEM.

## Air-gapped runners

What each job needs from outside the runner's network:

| Job | Needs | Without internet |
|---|---|---|
| `openctem-sast` | nothing: the rules pack is in the `ci-opengrep` image | works; a registry pack (`--sast-rules p/...`) needs internet, use the pack or rules in the repository |
| `openctem-secrets` | nothing | works |
| `openctem-iac` | trivy's checks bundle (falls back to the checks built into trivy) | works |
| `openctem-sca`, `openctem-container` | trivy's vulnerability database, downloaded when the job runs | fails (exit 2) with `failed to download vulnerability DB` and the fix, until the database is mirrored |
| every job | the template (`include: remote`) and the images on `ghcr.io` | copy the template into the project and mirror the images |

1. Mirror the images by digest into your registry (verify them first, see
   [images.md](images.md)) and change the `image:` lines of a copied template.
2. Mirror trivy's database (`mirror.gcr.io/aquasec/trivy-db:2`, and
   `mirror.gcr.io/aquasec/trivy-java-db:1` for Java) into an OCI registry the
   runner reaches, and set on the trivy jobs:

   ```yaml
   variables:
     TRIVY_DB_REPOSITORY: registry.example.com/aquasec/trivy-db:2
     TRIVY_JAVA_DB_REPOSITORY: registry.example.com/aquasec/trivy-java-db:1
   ```

   or keep a populated cache volume outside the checkout in `TRIVY_CACHE_DIR`
   (see [Cache](#cache)) and set `TRIVY_SKIP_DB_UPDATE: "true"`.
3. OpenCTEM itself must be reachable from the runner to report; when it is
   not, the jobs keep their reports and pass (see
   [troubleshooting](troubleshooting.md#openctem-is-down)).

## Locked-down runners

- **Another user than the image's.** The images run as uid 1001. A runner
  that starts them as another user (OpenShift, a Kubernetes `runAsUser`)
  cannot write the image's trivy cache: the job then downloads the database
  into a private directory of its own and says so in the log. Set
  `TRIVY_CACHE_DIR` to a writable volume outside the checkout to keep it.
- **Read-only root file system.** `openctem-ci` and the tools need a writable
  temporary directory outside the checkout: mount an `emptyDir` at `/tmp` (or
  set `TMPDIR` to one). The sca job needs room there for trivy's database (about
  1 GB unpacked) unless `TRIVY_CACHE_DIR` holds it.
- **Disk space.** `no space left on device` in a tool error means the
  temporary directory or the cache is full; the log line names the fix.

