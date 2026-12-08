package main

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/ci/internal/platform"
	"github.com/openctemio/ci/internal/redact"
	"github.com/openctemio/ci/internal/scanner"
)

// Upload states of a status file.
const (
	uploadDone    = "uploaded"
	uploadFailed  = "not_uploaded"
	uploadSkipped = "skipped"
)

// classRe is the shape of an upload reason or error class: a short fixed
// word, never free text (it travels to the platform with the verdict).
var classRe = regexp.MustCompile(`^([a-z][a-z0-9_]{0,31})?$`)

func validUploadState(s string) bool {
	switch s {
	case "", uploadDone, uploadFailed, uploadSkipped:
		return true
	}
	return false
}

// uploadClass is why an upload failed, as a fixed word: http_<status>,
// refused, timeout, network (no connection), tls (an untrusted
// certificate) or error (anything else).
func uploadClass(err error) string {
	var se *platform.StatusError
	switch {
	case errors.As(err, &se):
		return fmt.Sprintf("http_%d", se.Status)
	case errors.Is(err, platform.ErrRefused):
		return "refused"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case platform.TrustHint(err) != "":
		return "tls"
	case !platform.Unreachable(err):
		return "error"
	}
	return "network"
}

// outageReason reports whether an upload reason (uploadClass) is an outage
// of the platform: no connection, a time limit, 408, 429 or 5xx.
func outageReason(reason string) bool {
	switch reason {
	case "network", "timeout", "http_408", "http_429":
		return true
	}
	return strings.HasPrefix(reason, "http_5")
}

// errorClass is the kind of a scan failure, as a fixed word. The full
// message stays in the job log and the status file's error.
func errorClass(err error) string {
	var cre *cannotReportError
	switch {
	case errors.As(err, &cre):
		return cre.class
	case errors.Is(err, redact.ErrSecretInOutput):
		return "redaction_failed"
	case errors.Is(err, scanner.ErrTimeout):
		return "timeout"
	case errors.Is(err, scanner.ErrCacheInCheckout):
		return "cache_in_checkout"
	case errors.Is(err, scanner.ErrToolMissing):
		return "tool_missing"
	}
	return "scan_failed"
}

// capabilityState is how the capability of a status ended, for the verdict
// request.
func (st status) capabilityState() platform.CapabilityState {
	cs := platform.CapabilityState{Name: st.Capability, Tool: st.Tool}
	switch {
	case !st.OK && st.Partial:
		cs.State, cs.Reason = "partial", st.ErrorClass
	case !st.OK:
		cs.State, cs.Reason = "failed", st.ErrorClass
	case st.Upload == uploadDone || st.Pushed:
		cs.State = "uploaded"
	default:
		cs.State, cs.Reason = uploadFailed, st.UploadReason
	}
	return cs
}

// markPartial labels a report as what a failed tool found before failing:
// partial coverage (the platform never resolves anything from it) and the
// failure, so it can never be read as a clean scan.
func markPartial(r *ctis.Report, class string) {
	r.Metadata.CoverageType = ctis.CoveragePartial
	// The target did not finish: nothing is ever called gone from this
	// report, and the failure cannot be read as a clean scan.
	tc := ctis.TargetClassToolError
	if class == "timeout" {
		tc = ctis.TargetClassTimeout
	}
	setTarget(r, ctis.TargetFailed, tc)
}

// failPartial uploads what a failed tool found, marked partial, and fails
// the scan. The results are not written to the job's reports: they are
// incomplete, and the job fails anyway.
func (s *scanJob) failPartial(ctx context.Context, report *ctis.Report, toolErr error) int {
	if s.pr != nil {
		if _, err := s.pr.Upload(ctx, report); err != nil {
			s.warnf("the partial results could not be uploaded to OpenCTEM: %v", err)
			s.status.Upload, s.status.UploadReason = uploadFailed, uploadClass(err)
		} else {
			s.status.Upload, s.status.Partial = uploadDone, true
			s.logf("[%s] %d result(s) found before the failure were uploaded, marked partial", s.c.Name, len(report.Findings))
		}
	}
	return s.fail(ctx, toolErr)
}
