### Added: the organization can make an outage fail the job

- OpenCTEM's gate policy has a setting **Fail the job when the platform cannot be reached** (off by default). When it is on, an outage after the job signed in ends the job with exit code 2 and says that the change was not judged; `OPENCTEM_ON_UPLOAD_ERROR=warn` and `--fail-on` do not change that. In a pipeline with a `gate` job the scan jobs keep their reports, and the `gate` job fails if OpenCTEM is still down.
- Nothing changes without the setting, or with a platform that does not have it. A job that cannot sign in at all still passes with the warning unless the pipeline sets `OPENCTEM_ON_UPLOAD_ERROR=fail`.
