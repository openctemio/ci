### Behaviour change: an OpenCTEM outage no longer fails the build

- When OpenCTEM cannot be reached (no connection, a timeout, a resolver that does not answer, or 408, 429 or 5xx after the retries), a scan job that is its own gate and the `gate` job of an aggregate pipeline now pass with a loud warning (`THE RESULTS WERE NOT UPLOADED: OpenCTEM could not be reached`, `THE VERDICT IS NOT KNOWN`) instead of exiting 2. With `--fail-on` the local gate decides on the job's own results. Before, a platform outage failed every pipeline that used the templates.
- A failed or missing scan still fails the gate, and every error that is not an outage still fails the job: a refused token, a rejected request, an untrusted TLS certificate (the log now names `SSL_CERT_FILE`), a host name that does not exist.
- To keep a protected branch fail-closed (it must never pass unjudged), set `OPENCTEM_ON_UPLOAD_ERROR: fail` (flag `--on-upload-error fail`) for that branch's pipelines: an outage then fails the job again. `gate` takes the flag too. Set `OPENCTEM_FAIL_ON` as well when the local results alone should decide.
- Docs: docs/troubleshooting.md, docs/architecture.md
