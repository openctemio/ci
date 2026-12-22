### Fixed: the job no longer asks the platform for pages of decided results

- The job could ask `POST /api/v1/ci/runs/{id}/known` for more decided results, a route the platform does not have. The platform sends the decided results in the upload reply and marks a list it cut short; the job now reads only that, reports a cut list as incomplete, and makes no second request.
