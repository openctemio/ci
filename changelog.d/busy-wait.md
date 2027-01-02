### Changed: a busy OpenCTEM is waited for, and is never reported as a pass

- A busy answer (429, 503 with `Retry-After`, or `INGEST_PENDING`) is no longer counted as an outage right away and no longer uses up `OPENCTEM_RETRIES`. The job waits as the answer asks, within one budget for sign-in, upload and verdict: `OPENCTEM_GATE_WAIT` (default `10m`; with `0` a busy answer only gets the `OPENCTEM_RETRIES` repeats, as before). Jobs that hit a busy platform can therefore run longer than before, so the time limits of the reusable GitHub workflow and of the example pipelines are raised; check the limits of pipelines you wrote.
- `CI_ISSUER_UNAVAILABLE` and "CI uploads are not available right now" are faults, not a busy platform: they are handled as an outage, and the log says which it was.
- On GitHub and Azure DevOps the job gets a new identity token when the old one would expire during the wait. Elsewhere a job has one token: when it would expire, the job stops waiting.
- When the job stops waiting the log says `Not judged yet: OpenCTEM is busy`, not that it passed. The exit code is as for an outage: 0 by default, 2 with `--on-upload-error fail` or when the organization's gate policy fails unjudged jobs; findings over `--fail-on` still exit 1.
- What counts as an outage (no connection, a time limit, any other 5xx) is unchanged.
