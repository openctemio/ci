package main

import (
	"fmt"
	"io"

	"github.com/openctemio/ci/internal/gate"
)

// notJudgedByPolicy ends a job that OpenCTEM could not judge in an
// organization whose gate policy does not let that pass. The exit code is the
// one for a result that cannot be trusted, not the one for findings.
func notJudgedByPolicy(stderr io.Writer) int {
	_, _ = fmt.Fprintln(stderr, "Error: OpenCTEM could not be reached, so this change was not judged. "+
		"Your organization does not let unjudged changes pass. Run the job again when OpenCTEM answers. "+
		"An administrator can change this in the gate policy.")
	return gate.ExitError
}
