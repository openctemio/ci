package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/ci/internal/capability"
	"github.com/openctemio/ci/internal/ciinfo"
	"github.com/openctemio/ci/internal/gate"
	"github.com/openctemio/ci/internal/platform"
	"github.com/openctemio/ci/internal/repopolicy"
)

// cmdGate is the final job of a pipeline that ran several capability jobs
// in aggregate mode: it joins the same platform run and asks for the
// verdict on everything they reported. A capability that is expected but
// did not report (no status, a failed scan, a failed upload) is a scan
// failure, which fails the gate: a broken scan never passes.
func cmdGate(ctx context.Context, args []string, stdout, stderr io.Writer, e env) int {
	fs := flag.NewFlagSet("gate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("status-dir", ".", "directory holding the *.status.json files of the capability jobs")
	expect := fs.String("expect", e.getenv("OPENCTEM_CAPABILITIES"), "capabilities that must have reported, e.g. sast,sca,secrets")
	failOn := fs.String("fail-on", e.getenv("OPENCTEM_FAIL_ON"), "local gate threshold, used when the platform gate cannot decide")
	noPush := fs.Bool("no-push", false, "do not ask the platform; decide locally with --fail-on")
	onErr := fs.String("on-upload-error", e.getenv("OPENCTEM_ON_UPLOAD_ERROR"), "fail: an OpenCTEM outage fails the gate (exit 2); by default an outage warns and the local gate (--fail-on) decides, or the job passes")
	if err := fs.Parse(args); err != nil {
		return gate.ExitError
	}
	switch *onErr = strings.ToLower(strings.TrimSpace(*onErr)); *onErr {
	case "", "warn", "fail":
	default:
		_, _ = fmt.Fprintf(stderr, "Error: --on-upload-error must be warn or fail\n")
		return gate.ExitError
	}
	if *failOn != "" && !gate.ValidThreshold(*failOn) {
		_, _ = fmt.Fprintf(stderr, "Error: invalid --fail-on %q\n", *failOn)
		return gate.ExitError
	}
	caps, err := capability.Parse(*expect)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: --expect: %v\n", err)
		return gate.ExitError
	}
	statuses, err := readStatuses(*dir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return gate.ExitError
	}

	info := ciinfo.Detect(e.getenv)
	var pr *platform.Run
	if !*noPush && !info.Fork {
		cfg := platform.ConfigFromEnv(e.getenv)
		cfg.Aggregate = true
		cfg.UserAgent = "openctem-ci/" + Version
		cfg.OnBusyWait = noteBusy(stderr)
		if r, err := platform.New(cfg); err == nil {
			pr = r
			raw, name, err := repopolicy.Load(info.Workspace)
			if err != nil {
				_, _ = fmt.Fprintf(stderr, "Error: %s\n", platform.Sanitize(err.Error()))
				return gate.ExitError
			}
			if raw != nil {
				pr.SetRepoPolicy(raw)
				_, _ = fmt.Fprintf(stdout, "Gate settings from %s are sent with the verdict request (they can only tighten the gate).\n", name)
			}
		} else if strings.TrimSpace(e.getenv(platform.EnvTenantID)) != "" {
			// Configured to report but cannot: the verdict would be a local
			// one nobody asked for, so the gate fails closed.
			rerr := reportingError(err, nonEmpty(cfg.IDTokenVar, platform.DefaultIDTokenVar))
			if enforced(e.getenv) {
				_, _ = fmt.Fprintf(stderr, "Error: %s\n", platform.Sanitize(rerr.Error()))
				return gate.ExitError
			}
			_, _ = fmt.Fprintf(stderr, "Warning: %s; local gate only (%s=false)\n", platform.Sanitize(rerr.Error()), envEnforce)
		}
	}

	// busy: OpenCTEM stayed busy for a request of this job or of a scan job.
	busy := false

	// Catch up: upload, with this job's own token into the same run, every
	// report a scan job kept because its own upload failed.
	if pr != nil {
		for name, st := range statuses {
			if !st.OK || st.Pushed || st.Pending == "" || !contains(caps, name) {
				continue
			}
			if err := uploadPending(ctx, pr, st); err != nil {
				st.Busy = platform.Busy(err)
				if st.Busy {
					_, _ = fmt.Fprintf(stderr, "Warning: %s\n", busyNotJudged)
				}
				_, _ = fmt.Fprintf(stderr, "Warning: the %s results kept by their job could not be uploaded: %s\n",
					platform.Sanitize(name), platform.Sanitize(err.Error()))
				st.UploadReason = uploadClass(err)
				statuses[name] = st
				continue
			}
			st.Pushed, st.Upload, st.UploadReason, st.Busy = true, uploadDone, "", false
			statuses[name] = st
			_, _ = fmt.Fprintf(stdout, "Uploaded the %s results its job could not upload.\n", platform.Sanitize(name))
		}
	}

	// notUploaded counts the capabilities that scanned but did not reach
	// OpenCTEM because it was down: failures for the platform's verdict (it
	// judges only what reached it), not for the local gate, which has their
	// results.
	failures, notUploaded, tally := 0, 0, gate.Tally{}
	var states []platform.CapabilityState
	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "CAPABILITY\tTOOL\tSTATUS\tFINDINGS")
	for _, c := range caps {
		st, ok := statuses[c.Name]
		state := "ok"
		cs := st.capabilityState()
		switch {
		case !ok:
			state, failures = "missing (the job did not report)", failures+1
			cs = platform.CapabilityState{Name: c.Name, Tool: c.Tool, State: "missing"}
		case !st.OK:
			state, failures = "failed: "+platform.Sanitize(st.Error), failures+1
			if st.Partial {
				state += " (partial results uploaded)"
			}
		case pr != nil && !st.Pushed:
			// The platform judges only what reached it.
			state, failures = "not uploaded"+parenthesize(st.UploadReason), failures+1
			if outageReason(st.UploadReason) {
				notUploaded++
				busy = busy || st.Busy
			}
			cs = platform.CapabilityState{Name: c.Name, Tool: st.Tool, State: uploadFailed, Reason: st.UploadReason}
		}
		if !capNameRe.MatchString(cs.Tool) {
			cs.Tool = c.Tool // the status file is a job's claim: only a plain tool name goes to the platform
		}
		states = append(states, cs)
		if ok {
			tally.Add(st.Tally)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%d\n", c.Name, c.Tool, state, st.Tally.Total())
	}
	_ = tw.Flush()
	for _, c := range caps {
		if st := statuses[c.Name]; len(st.UnusedConfig) > 0 {
			_, _ = fmt.Fprintf(stdout, "Note: %s: %s\n", c.Name, unusedConfigNote(st.UnusedConfig))
		}
	}
	for name, st := range statuses {
		if contains(caps, name) {
			continue
		}
		if !st.OK {
			// A scan that ran and failed counts even when it is not listed: a
			// capability dropped from --expect must not hide its failure.
			_, _ = fmt.Fprintf(stderr, "Error: the %q scan ran and failed (it is not in --expect; turn its job off to leave it out)\n", platform.Sanitize(name))
			failures++
			cs := st.capabilityState()
			if !capNameRe.MatchString(cs.Name) || !capNameRe.MatchString(cs.Tool) {
				cs.Name, cs.Tool = "unexpected", ""
			}
			states = append(states, cs)
			continue
		}
		_, _ = fmt.Fprintf(stderr, "Warning: a status for %q was found but not expected; it is ignored\n", platform.Sanitize(name))
	}

	if pr != nil {
		v, err := pr.Evaluate(ctx, failures, states...)
		failOnOutage := pr.FailOnOutage()
		for _, st := range statuses {
			failOnOutage = failOnOutage || st.FailOnOutage
		}
		busy = busy || platform.Busy(err)
		gateError := "the OpenCTEM gate could not be reached"
		if platform.Busy(err) {
			gateError = busyNotJudged
		}
		switch {
		case failOnOutage && err != nil && platform.Unreachable(err):
			_, _ = fmt.Fprintf(stderr, "Warning: %s: %s\n", gateError, platform.Sanitize(err.Error()))
			return notJudgedByPolicy(stderr, platform.Busy(err))
		case failOnOutage && err == nil && notUploaded > 0 && outageOnlyFailure(v):
			// OpenCTEM answers again, without the results its outage kept
			// from it.
			platform.WriteVerdict(stdout, v)
			return notJudgedByPolicy(stderr, busy)
		case err == nil && notUploaded > 0 && failures == notUploaded && *onErr != "fail" && outageOnlyFailure(v):
			// OpenCTEM answers again, but it fails the run only for what its
			// outage kept from it: judged here, from those jobs' own results.
			platform.WriteVerdict(stdout, v)
			if busy {
				_, _ = fmt.Fprintf(stderr, "Warning: %s. Its verdict fails the run only for the %d capability(ies) it had not received; that does not fail the build (set OPENCTEM_ON_UPLOAD_ERROR=fail to fail it)\n", busyNotJudged, notUploaded)
				failures = 0
				break
			}
			_, _ = fmt.Fprintf(stderr, "Warning: OpenCTEM fails the run only for the %d capability(ies) it could not receive while it was down; an OpenCTEM outage does not fail the build (set OPENCTEM_ON_UPLOAD_ERROR=fail to fail it)\n", notUploaded)
			failures = 0
		case err == nil:
			platform.WriteVerdict(stdout, v)
			if v.Failed() {
				return gate.ExitFail
			}
			return gate.ExitPass
		default:
			_, _ = fmt.Fprintf(stderr, "Warning: %s: %s\n", gateError, platform.Sanitize(err.Error()))
			if *onErr == "fail" || !platform.Unreachable(err) {
				if h := platform.TrustHint(err); h != "" {
					_, _ = fmt.Fprintf(stderr, "Fix: %s\n", h)
				}
				if *failOn == "" {
					why := "the platform gate is unreachable"
					if busy {
						why = "OpenCTEM is busy"
					}
					_, _ = fmt.Fprintf(stderr, "Error: %s and no --fail-on threshold is set\n", why)
					return gate.ExitError
				}
				break
			}
			// An outage of the platform does not fail the build: what did not
			// reach it because it is down is judged here, from its job's results.
			failures -= notUploaded
			if busy {
				_, _ = fmt.Fprintln(stderr, "Warning: THE VERDICT IS NOT KNOWN: a busy OpenCTEM does not fail the build (set OPENCTEM_ON_UPLOAD_ERROR=fail to fail it)")
				break
			}
			_, _ = fmt.Fprintln(stderr, "Warning: THE VERDICT IS NOT KNOWN: an OpenCTEM outage does not fail the build (set OPENCTEM_ON_UPLOAD_ERROR=fail to fail it)")
		}
		if *failOn != "" {
			_, _ = fmt.Fprintf(stdout, "Falling back to the local gate (--fail-on %s)\n", *failOn)
		}
	}
	if failures > 0 {
		_, _ = fmt.Fprintf(stderr, "Error: %d capability scan(s) did not complete; the result is not trusted\n", failures)
		return gate.ExitError
	}
	if *failOn == "" {
		if busy {
			_, _ = fmt.Fprintln(stdout, busyNotJudged+".")
			return gate.ExitPass
		}
		_, _ = fmt.Fprintln(stdout, "No gate: every capability reported (set --fail-on or report to OpenCTEM for a verdict).")
		return gate.ExitPass
	}
	r, err := gate.Decide(tally, *failOn)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return gate.ExitError
	}
	return printLocalGate(stdout, r, busy)
}

// outageOnlyFailure reports whether a failing verdict fails only because
// results are missing (a failed or not uploaded capability, no results, an
// upload the platform could not apply), with no blocking finding. A verdict
// that names no reason is not waived.
func outageOnlyFailure(v *platform.Verdict) bool {
	if v == nil || !v.Failed() || v.Summary.Blocking > 0 || len(v.Reasons) == 0 {
		return false
	}
	for _, r := range v.Reasons {
		switch r.Code {
		case "scan_failure", "capability_failed", "no_results", "upload_not_applied":
		default:
			return false
		}
	}
	return true
}

func contains(caps []capability.Capability, name string) bool {
	for _, c := range caps {
		if c.Name == name {
			return true
		}
	}
	return false
}

// cmdCapabilities lists the capabilities.
func cmdCapabilities(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("capabilities", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return gate.ExitError
	}
	all := capability.All()
	if *asJSON {
		type row struct {
			Name         string `json:"name"`
			ID           string `json:"id"`
			Tool         string `json:"tool"`
			Image        string `json:"image"`
			GitLabReport string `json:"gitlab_report"`
			GitLabFile   string `json:"gitlab_file"`
			Target       string `json:"target"`
		}
		rows := make([]row, 0, len(all))
		for _, c := range all {
			rows = append(rows, row{c.Name, c.ID, c.Tool, capability.Registry + "/" + c.Image, c.GitLabReport, c.GitLabFile, string(c.Target)})
		}
		b, _ := json.MarshalIndent(rows, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(b))
		return 0
	}
	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "NAME\tID\tTOOL\tIMAGE\tGITLAB REPORT\tTARGET")
	for _, c := range all {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", c.Name, c.ID, c.Tool, capability.Registry+"/"+c.Image,
			strings.Join([]string{c.GitLabReport, c.GitLabFile}, ": "), c.Target)
	}
	_ = tw.Flush()
	return 0
}

// uploadPending uploads a report a scan job kept for the gate.
func uploadPending(ctx context.Context, pr *platform.Run, st status) error {
	b, err := readPending(st)
	if err != nil {
		return err
	}
	// Decode reads CTIS 2.x only: a report a job of an older openctem-ci left
	// behind is refused with the error that names the upgrade.
	report, _, err := ctis.Decode(bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("not a CTIS %s report: %w", ctis.SchemaVersion, err)
	}
	if err := report.Validate(); err != nil {
		return fmt.Errorf("not a valid CTIS %s report: %w", ctis.SchemaVersion, err)
	}
	_, err = pr.Upload(ctx, &report)
	return err
}
