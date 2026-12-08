# GitHub Actions

Two ways to run OpenCTEM scans in GitHub Actions.

## Reusable workflow: one parallel job per capability (recommended)

```yaml
name: Security
on:
  pull_request:
  push:
    branches: [main]

jobs:
  openctem:
    uses: openctemio/ci/.github/workflows/scan.yml@v0.7.0   # a release tag, or a commit
    with:
      capabilities: sast,sca,secrets,iac
      api-url: https://openctem.example.com
      tenant-id: <organization id>
      upload-sarif: true        # also show findings in GitHub code scanning
    permissions:
      contents: read
      id-token: write           # report with the job's OIDC identity
      security-events: write    # required, even with upload-sarif: false
```

Every capability runs in its own job and image, in parallel, and reports
into **one** OpenCTEM CI run; a final `gate` job asks the platform gate for
the verdict on all of them. A capability job that fails, is cancelled or does
not upload fails the gate. The workflow runs the action of its own commit
(`job.workflow_sha`), so a release tag such as `@v0.7.0` is fully pinned.

The caller must grant all three permissions: GitHub checks the permissions
of every job of a reusable workflow when it starts, so a missing
`security-events: write` fails the run even when `upload-sarif` is false.
Use the action below for a job without it.

Pin to a full release tag (`vX.Y.Z`) or a commit. By default the images
run with the tag of the action or workflow ref when it is a release tag,
else `edge`; set `image-tag` when you pin to a commit.

## Action: one job

```yaml
jobs:
  openctem:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@<sha> # pin actions by commit
        with:
          persist-credentials: false
      - uses: openctemio/ci@v0.7.0   # a release tag, or a commit
        with:
          capabilities: sast,secrets
          api-url: https://openctem.example.com
          tenant-id: <organization id>
```

Several capabilities run in sequence in the job, report into one run and
are judged once.

On pull requests `sast` is diff-aware: it reports only findings new since
the merge base with the target branch. Check out with `fetch-depth: 0` for
that (the reusable workflow does it for the sast job); with a shallow
checkout the scan runs in full and says so. `diff: off` (or
`OPENCTEM_DIFF=off`) always scans in full. Default-branch runs always scan
in full, which keeps OpenCTEM's baseline complete.

On pull requests `secrets` scans the commits the pull request adds, which
needs the history too: with a shallow checkout it falls back to scanning the
files of the checkout, so a secret that an earlier commit added and a later
one removed is not seen. The reusable workflow checks out the full history
for the secrets job on pull requests; with the action in your own job, use
`fetch-depth: 0` on `actions/checkout`.

## Tag pushes

The action and the reusable workflow run on whatever events the calling
workflow lists. To scan tags, add them to its trigger:

```yaml
on:
  push:
    branches: [main]
    tags: ['v*']
```

A tag run:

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

## Inputs

Inputs of both the action and the reusable workflow:

| Input | Default | |
|---|---|---|
| `capabilities` | `sast,sca,secrets` | `sast`, `sca`, `secrets`, `iac`, `container`, or `all` |
| `api-url`, `tenant-id` | | turn on reporting (OIDC; needs `id-token: write`) |
| `oidc-audience` | `openctem:tenant:<id>` | when the trust configuration uses another audience |
| `target` | `.` | directory to scan, inside the checkout |
| `image` | | image to scan (`container`) |
| `fail-on` | | local gate threshold when the platform gate cannot decide |
| `secrets-history` | `change` | `all`: outside a pull request the secrets scan covers every commit of the history ([below](#scheduled-scan-of-the-whole-history)); the reusable workflow then clones the full history for the secrets job |
| `enforce` | `true` | `false`: a failing gate does not fail the job (a scan error still does), and a job with `tenant-id` but no OIDC token runs as a scan only instead of failing |
| `upload-sarif` | `false` | upload SARIF to GitHub code scanning (`security-events: write`) |
| `trivy-db-repository` | | air-gapped runners: an OCI reference of a mirror of trivy's vulnerability database, for example `registry.example.com/aquasec/trivy-db:2`. Sets `TRIVY_DB_REPOSITORY` for the `sca`, `iac` and `container` scans; empty keeps trivy's default. The mirror must be reachable from the runner (`ca-bundle` covers a private CA) |
| `image-tag` | the action or workflow version, else `edge` | image tag |
| `scanner-image` | | run this image for every capability instead of the per-tool images (testing a build) |
| `verify-signature` | `true` | resolve the tag to a digest, verify its cosign signature, run the digest |

Inputs of the action only:

| Input | Default | |
|---|---|---|
| `path` | `.` | directory of the checkout, relative to the workspace |
| `sast-rules` | the OpenCTEM rules pack in the image | `openctem` (the image's signed rules pack), a path in the repository, or a registry pack the engine fetches on the runner |
| `semgrep-config` | | deprecated alias of `sast-rules` |
| `aggregate` | `auto` | `auto` (several capabilities report into one run and one gate decides), `true` or `false` |
| `skip-gate` | `false` | with `aggregate`: do not run the gate here (a later job runs `command: gate`) |
| `command` | `scan` | `scan`, or `gate` (judge the status files of earlier capability jobs in `status-dir`) |
| `status-dir` | | `command: gate`: directory, relative to the workspace, holding the `*.status.json` files |
| `code-snippets` | | `false` sends SAST and IaC results without their code (only the hash of the flagged lines); empty keeps the default, which sends the flagged lines and five lines around them with credentials masked. Sets `OPENCTEM_CODE_SNIPPETS` in the scanner container |
| `ca-bundle` | | self-hosted runners with a private CA: a PEM file in the workspace with every CA the scan must trust ([below](#self-hosted-runners-proxy-and-private-ca)) |

Outputs of the action: `exit-code` (0 pass, 1 gate failed, 2 a scan cannot
be trusted), `sarif-dir`, `status-dir`. The reusable workflow outputs
`exit-code`.

## Scheduled scan of the whole history

A secret that was committed and later removed from the files is still in the
repository's history, and in every clone of it. Pull requests scan only their
own commits and branch pushes scan the checked-out files, so an old leak is
never seen. Run a scheduled workflow that scans every commit:

```yaml
name: OpenCTEM secrets history
on:
  schedule:
    - cron: '17 3 * * 0'   # weekly
  workflow_dispatch:
permissions:
  contents: read
  id-token: write
  security-events: write
jobs:
  history:
    uses: openctemio/ci/.github/workflows/scan.yml@v0.7.0
    with:
      capabilities: secrets
      secrets-history: all
      enforce: false        # report; do not mark the schedule red
      api-url: https://openctem.example.com
      tenant-id: <organization id>
```

- The reusable workflow clones the full history for the secrets job. With the
  action, check out with `fetch-depth: 0`; a shallow clone is scanned with a
  warning, and only its commits are covered.
- A schedule runs on the default branch, so OpenCTEM records the run as a
  full scan of the default branch, not a diff. A secret found only in an old
  commit is a finding like any other: rotate it, then close it. A later scan
  of the files that no longer sees it marks it as not observed; it is never
  closed for that.
- The trust configuration must admit the `schedule` event (leave **Events**
  empty, or add it).
- A large history takes longer: raise the job's `timeout-minutes` if needed.
- Raw secret values never leave the job: the results are masked and keyed as
  in every other scan.

## Trivy database cache

The `sca`, `iac` and `container` capabilities run trivy, which needs its
vulnerability database (and, for `iac`, its checks bundle). The action keeps
them between runs with no setup:

| | |
|---|---|
| Path on the runner | `$RUNNER_TEMP/openctem-trivy-cache`, mounted as the image's trivy cache directory (`/home/openctem/.cache/trivy`): outside the checkout, so a pull request cannot commit a database the scan would trust |
| Cache key | `openctem-trivy-<runner OS>-<run id>`, restored from the newest `openctem-trivy-<runner OS>-` entry. Every run saves its own entry; GitHub removes the oldest when the repository's cache is full |
| When it is used | whenever `capabilities` includes `sca`, `iac`, `container` or `all`, in the action and in each job of the reusable workflow |
| Freshness | trivy downloads a newer database when the cached one is due for an update, so a restored cache never pins an old database |

A cache saved by a pull request run is visible only to that pull request
(GitHub scopes caches to the branch that saved them), so it cannot change
what a default-branch run scans.

**Air-gapped or self-hosted runners without internet.** The action passes
only its own variables into the scanner container, so `TRIVY_*` variables set
on the job do not reach trivy. On such runners run the image directly, as for
[other CI systems](other-ci.md), with your mirror of the databases:

```bash
docker run --rm --read-only --tmpfs /tmp \
  --user "$(id -u):$(id -g)" --tmpfs "/home/openctem:uid=$(id -u),gid=$(id -g)" \
  -e OPENCTEM_WORKSPACE=/src -v "$GITHUB_WORKSPACE:/src:ro" \
  -e TRIVY_CACHE_DIR=/trivy-cache -v /srv/trivy-cache:/trivy-cache \
  -e TRIVY_DB_REPOSITORY=registry.example.com/aquasec/trivy-db:2 \
  -e TRIVY_JAVA_DB_REPOSITORY=registry.example.com/aquasec/trivy-java-db:1 \
  ghcr.io/openctemio/ci-trivy:v0.7.0 scan --capability sca --no-push --fail-on high
```

Mirror `mirror.gcr.io/aquasec/trivy-db:2` (and `trivy-java-db:1` for Java)
into a registry the runner reaches, or keep a populated cache volume and set
`TRIVY_SKIP_DB_UPDATE=true`. To report to OpenCTEM from such a job, pass the
reporting variables as in [other-ci.md](other-ci.md). GitLab:
[Air-gapped runners](gitlab.md#air-gapped-runners).

## Security notes

- **No stored key.** The job's OIDC token is exchanged for a run token of at
  most 15 minutes; set up the trust in OpenCTEM (**Discovery > CI/CD > Trust
  and gate**). GitHub Enterprise Server and enterprise issuers are set there
  too (**GitHub Enterprise issuer**). Do not grant `id-token: write` to jobs that do not need it.
- **Forks.** A fork pull request gets no OIDC token from GitHub and is
  detected by `openctem-ci`: it scans only and never uploads. Do not run the
  scan on `pull_request_target` with the fork's code.
- **Isolation.** Each capability runs with `docker run --read-only
  --cap-drop ALL --security-opt no-new-privileges`, as the runner user; the
  checkout is mounted at `/src`, outputs go to `$RUNNER_TEMP/openctem`, and
  the OIDC request variables are passed only when reporting is on.
- **Pinned images.** Images are resolved to a digest and their signature is
  verified against `openctemio/ci`'s image workflow before they run.

## Self-hosted runners: proxy and private CA

The action passes the job's `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`
(either case) into each scanner container by name, so a proxy URL with
credentials never appears on a command line. For a private CA (a TLS
inspecting proxy, an internal OpenCTEM), commit or create a PEM bundle in
the workspace with every CA the scan must trust, the public roots included,
and set `ca-bundle`:

```yaml
      - uses: openctemio/ci@v0.7.0
        with:
          capabilities: sast,sca,secrets
          ca-bundle: .ci/ca-bundle.pem
```

It is mounted read-only and used for the scanners' downloads (rules,
vulnerability database) and for the upload to OpenCTEM.

The image signature is checked against the build that made it: an image
of release `vX.Y.Z` must be signed by this repository's image workflow at
the tag `vX.Y.Z`, `edge` by its build of `main`.
