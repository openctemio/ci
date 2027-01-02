### Changed: a busy OpenCTEM is waited for, and is never reported as a pass

- A busy answer (429, 503 with `Retry-After`, or `INGEST_PENDING`) is no longer counted as an outage right away and no longer uses up `OPENCTEM_RETRIES`. The job waits as the answer asks, within one budget for sign-in, upload and verdict: `OPENCTEM_GATE_WAIT` (default `10m`, `0` does not wait). Jobs that hit a busy platform can therefore run longer than before.
- On GitHub and Azure DevOps the job gets a new identity token when the old one would expire during the wait. Elsewhere a job has one token: when it would expire, the job stops waiting.
- When the job stops waiting the log says `Not judged yet: OpenCTEM is busy`, not that it passed. The exit code is as for an outage: 0 by default, 2 with `--on-upload-error fail` or when the organization's gate policy fails unjudged jobs; findings over `--fail-on` still exit 1.
- What counts as an outage (no connection, a time limit, any other 5xx) is unchanged.
