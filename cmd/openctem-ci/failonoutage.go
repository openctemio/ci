package main

import (
	"fmt"
	"io"

	"github.com/openctemio/ci/internal/gate"
)

// busyNotJudged is how a job says that it stopped waiting for a busy
// OpenCTEM: the change has no verdict, so the log never says it passed.
const busyNotJudged = "Not judged yet: OpenCTEM is busy"

// notJudgedByPolicy ends a job that OpenCTEM could not judge in an
// organization whose gate policy does not let that pass. The exit code is the
// one for a result that cannot be trusted, not the one for findings.
func notJudgedByPolicy(stderr io.Writer, busy bool) int {
	if busy {
		_, _ = fmt.Fprintln(stderr, "Error: "+busyNotJudged+". Your organization requires a verdict, so this job fails. "+
			"Run the job again later. An administrator can change this in the gate policy.")
		return gate.ExitError
	}
	_, _ = fmt.Fprintln(stderr, "Error: OpenCTEM could not be reached, so this change was not judged. "+
		"Your organization does not let unjudged changes pass. Run the job again when OpenCTEM answers. "+
		"An administrator can change this in the gate policy.")
	return gate.ExitError
}

// printLocalGate prints the local gate's result. Without a verdict from a
// busy OpenCTEM, a threshold that blocks nothing is not called a pass.
func printLocalGate(w io.Writer, r gate.Result, busy bool) int {
	if busy && r.Passed {
		_, _ = fmt.Fprintf(w, "\n%s. The local --fail-on %s threshold found nothing that blocks; that is not a verdict on this change.\n",
			busyNotJudged, r.Threshold)
		return gate.ExitPass
	}
	return gate.Print(w, r)
}
