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
  - remote: https://raw.githubusercontent.com/openctemio/ci/v0.5.1/gitlab/templates/all.yml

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

## Diff-aware sast

In a merge request pipeline `openctem-sast` reports only findings new since
the merge base (`CI_MERGE_REQUEST_DIFF_BASE_SHA`). The commit must be in the
clone: raise `GIT_DEPTH` on the job (or `0`) for long-lived branches;
otherwise the job scans in full and says so. `OPENCTEM_DIFF: "off"` always
scans in full.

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
