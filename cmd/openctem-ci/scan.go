package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/openctemio/ctis/v2"
	"github.com/openctemio/ctis/v2/fingerprint"
	"github.com/openctemio/ctis/v2/importer"

	"github.com/openctemio/ci/internal/capability"
	"github.com/openctemio/ci/internal/ciinfo"
	"github.com/openctemio/ci/internal/claims"
	"github.com/openctemio/ci/internal/codehash"
	"github.com/openctemio/ci/internal/gate"
	"github.com/openctemio/ci/internal/gitlab"
	"github.com/openctemio/ci/internal/platform"
	"github.com/openctemio/ci/internal/redact"
	"github.com/openctemio/ci/internal/repopolicy"
	"github.com/openctemio/ci/internal/sarif"
	"github.com/openctemio/ci/internal/scanner"
	"github.com/openctemio/ci/internal/scope"
)

type scanFlags struct {
	capability    string
	target        string
	image         string
	sastRules     string
	semgrepConfig string
	sarifOut      string
	gitlabOut     string
	ctisOut       string
	statusOut     string
	failOn        string
	noPush        bool
	aggregate     bool
	timeout       time.Duration
	diff          string
	onUploadError string
	history       string
}

func cmdScan(ctx context.Context, args []string, stdout, stderr io.Writer, e env) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var f scanFlags
	fs.StringVar(&f.capability, "capability", e.getenv("OPENCTEM_CAPABILITY"), "capability to run: "+capability.Names())
	fs.StringVar(&f.target, "target", ".", "directory to scan, inside the workspace")
	fs.StringVar(&f.image, "image", "", "image reference to scan (container capability)")
	fs.StringVar(&f.sastRules, "sast-rules", e.getenv("OPENCTEM_SAST_RULES"), "sast rules: "+scanner.PackRules+" (the image's signed OpenCTEM rules pack, the default in ci-opengrep), a path in the repository, or a registry pack fetched on this runner (the default without a pack: "+scanner.DefaultSASTRules+")")
	fs.StringVar(&f.semgrepConfig, "semgrep-config", e.getenv("OPENCTEM_SEMGREP_CONFIG"), "deprecated: use -sast-rules")
	fs.StringVar(&f.sarifOut, "sarif", "", "write the findings as SARIF to this file")
	fs.StringVar(&f.gitlabOut, "gitlab-report", "", "write the findings as a GitLab security report to this file")
	fs.StringVar(&f.ctisOut, "ctis", "", "write the CTIS report to this file")
	fs.StringVar(&f.statusOut, "status", "", "write the job status for a later 'gate' job to this file")
	fs.StringVar(&f.failOn, "fail-on", e.getenv("OPENCTEM_FAIL_ON"), "local gate threshold (critical, high, medium, low, info), used when the platform gate cannot decide")
	fs.BoolVar(&f.noPush, "no-push", false, "do not upload to OpenCTEM (scan and write files only)")
	fs.BoolVar(&f.aggregate, "aggregate", false, "report into the run shared by all capability jobs of this pipeline; a final 'gate' job decides")
	fs.DurationVar(&f.timeout, "timeout", 30*time.Minute, "tool timeout")
	fs.StringVar(&f.diff, "diff", nonEmptyEnv(e.getenv("OPENCTEM_DIFF"), "auto"), "on a pull or merge request: auto (sast: only findings new since the merge base; secrets: only the change's commits) or off (full scan)")
	fs.StringVar(&f.history, "secrets-history", nonEmptyEnv(e.getenv("OPENCTEM_SECRETS_HISTORY"), "change"), "secrets outside a pull or merge request: change (the checked-out files) or all (every commit of the history; for a scheduled pipeline with the full clone)")
	fs.StringVar(&f.onUploadError, "on-upload-error", e.getenv("OPENCTEM_ON_UPLOAD_ERROR"), "warn or fail when the results cannot be uploaded or the verdict cannot be read (default: an OpenCTEM outage warns and the job passes; any other error fails, except with --aggregate, where the gate job uploads what is pending)")
	if err := fs.Parse(args); err != nil {
		return gate.ExitError
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return gate.ExitError
	}
	caps, err := capability.Parse(f.capability)
	if err != nil || len(caps) != 1 {
		if err == nil {
			err = errors.New("scan runs exactly one capability; run one job per capability")
		}
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return gate.ExitError
	}
	if f.diff != "auto" && f.diff != "off" {
		_, _ = fmt.Fprintf(stderr, "Error: --diff must be auto or off\n")
		return gate.ExitError
	}
	if f.history = strings.ToLower(f.history); f.history != "change" && f.history != "all" {
		_, _ = fmt.Fprintf(stderr, "Error: --secrets-history must be change or all\n")
		return gate.ExitError
	}
	if f.failOn != "" && !gate.ValidThreshold(f.failOn) {
		_, _ = fmt.Fprintf(stderr, "Error: invalid --fail-on %q\n", f.failOn)
		return gate.ExitError
	}
	// "" is the default: an outage of the platform warns (the build is not
	// failed for it), anything else fails the job unless --aggregate (the
	// gate job uploads what is pending). warn and fail apply to every error.
	switch f.onUploadError = strings.ToLower(strings.TrimSpace(f.onUploadError)); f.onUploadError {
	case "", "warn", "fail":
	default:
		_, _ = fmt.Fprintf(stderr, "Error: --on-upload-error must be warn or fail\n")
		return gate.ExitError
	}
	s := &scanJob{f: f, c: caps[0], stdout: stdout, stderr: stderr, e: e}
	return s.run(ctx)
}

type scanJob struct {
	f      scanFlags
	c      capability.Capability
	stdout io.Writer
	stderr io.Writer
	e      env

	info   ciinfo.Info
	pr     *platform.Run
	status status
	gitFn  gitRunner
	// busy: the job stopped waiting for a busy OpenCTEM.
	busy bool
}

// git is the git runner (tests replace scanJob.gitFn).
func (s *scanJob) git() gitRunner {
	if s.gitFn != nil {
		return s.gitFn
	}
	return runGit
}

func (s *scanJob) logf(format string, a ...any) { _, _ = fmt.Fprintf(s.stdout, format+"\n", a...) }
func (s *scanJob) warnf(format string, a ...any) {
	_, _ = fmt.Fprintf(s.stderr, "Warning: "+format+"\n", a...)
}

func (s *scanJob) run(ctx context.Context) int {
	s.info = ciinfo.Detect(s.e.getenv)
	s.c = scanner.Resolve(s.c, s.e.environ)
	s.status = status{Capability: s.c.Name, Tool: s.c.Tool}
	s.logf("openctem-ci %s: %s (%s) with %s", Version, s.c.Name, s.c.ID, s.c.Tool)

	targetAbs, targetRel, err := scope.ResolveTarget(s.info.Workspace, s.f.target)
	if err != nil {
		return s.fail(ctx, fmt.Errorf("target: %w", err))
	}
	if s.c.Target == capability.TargetImage {
		if err := scanner.CheckImageRef(strings.TrimSpace(s.f.image)); err != nil {
			return s.fail(ctx, err)
		}
	}
	if err := s.openRun(); err != nil {
		return s.fail(ctx, err)
	}
	if s.pr != nil {
		raw, name, err := repopolicy.Load(s.info.Workspace)
		if err != nil {
			return s.fail(ctx, err)
		}
		if raw != nil {
			s.pr.SetRepoPolicy(raw)
			s.logf("Gate settings from %s are sent with the verdict request (they can only tighten the gate).", name)
		}
	}

	baseline := ""
	// sast reports what the change adds compared with the merge base;
	// secrets scans only the change's commits (repository root only: the
	// commit range covers the whole repository, not a subdirectory).
	if s.c.Name == "sast" || (s.c.Name == "secrets" && targetRel == ".") {
		var note string
		baseline, note = baselineCommit(ctx, s.f.diff, s.info, s.e.getenv, s.git())
		s.logf("[%s] %s", s.c.Tool, note)
	}
	allHistory, err := s.allHistory(ctx, targetRel)
	if err != nil {
		return s.fail(ctx, err)
	}

	rules := strings.TrimSpace(s.f.sastRules)
	if rules == "" && strings.TrimSpace(s.f.semgrepConfig) != "" {
		rules = strings.TrimSpace(s.f.semgrepConfig)
		s.warnf("semgrep-config (OPENCTEM_SEMGREP_CONFIG) is deprecated: use sast-rules (OPENCTEM_SAST_RULES)")
	}
	start := time.Now()
	res, err := scanner.Run(ctx, s.c, scanner.Options{Target: targetAbs, Root: s.info.Workspace, Image: strings.TrimSpace(s.f.image),
		SASTRules: rules, BaselineCommit: baseline, AllHistory: allHistory, Timeout: s.f.timeout, Environ: s.e.environ, Stderr: s.stderr})
	// toolErr: the tool failed but wrote a report. What it found is kept,
	// marked partial, and the scan still fails: a crash is never "clean".
	toolErr := err
	if err != nil && (res == nil || !res.Partial) {
		return s.fail(ctx, err)
	}
	s.status.Version = res.Version
	if s.status.UnusedConfig = res.UnusedConfig; len(res.UnusedConfig) > 0 {
		s.warnf("[%s] %s", s.c.Name, unusedConfigNote(res.UnusedConfig))
	}
	if toolErr != nil {
		s.warnf("%s failed; the results it wrote before failing are kept, marked partial, and the scan counts as failed", s.c.Tool)
	} else {
		s.logf("[%s] finished in %s", s.c.Tool, res.Duration.Round(time.Millisecond))
	}

	known := redact.RawSecrets(res.Format, res.Output)
	// Secrets are fingerprinted from an HMAC under the key the platform
	// hands the run (per organization and repository): the raw value and the
	// key never enter the report, and without a key the report carries no
	// secret fingerprint at all (there is no unsalted path).
	var secretKey []byte
	if s.pr != nil && secretFormat(res.Format) {
		secretKey = s.pr.SecretKey(ctx)
	}
	report, err := s.convert(ctx, res, secretKey, known, targetAbs, targetRel)
	res.Output = nil // the raw output may hold secrets: drop it now
	if err != nil {
		if toolErr != nil {
			return s.fail(ctx, toolErr) // the partial report is unreadable: the tool's error is what counts
		}
		return s.fail(ctx, err)
	}
	markIncremental(report, baseline)
	markUnusedConfig(report, res.UnusedConfig)
	if toolErr != nil {
		markPartial(report, errorClass(toolErr))
	}
	ctisJSON, err := json.Marshal(report)
	if err != nil {
		return s.fail(ctx, err)
	}
	if err := redact.Check(ctisJSON, known); err != nil {
		return s.fail(ctx, err)
	}
	if toolErr != nil {
		return s.failPartial(ctx, report, toolErr)
	}
	shown := report
	var (
		decided map[int]string
		up      *platform.UploadResult
	)
	if s.pr != nil {
		var err error
		up, err = s.pr.Upload(ctx, report)
		if err != nil {
			s.warnf("the results could not be uploaded to OpenCTEM: %v", err)
			s.status.Tally = gate.TallyReport(report)
			s.printSummary(report)
			if err := s.writeOutputs(report, report, nil, ctisJSON, known, start); err != nil {
				return s.fail(ctx, err)
			}
			s.status.Error = "upload failed"
			s.status.Upload, s.status.UploadReason = uploadFailed, uploadClass(err)
			s.status.OK = true
			s.status.FailOnOutage = s.pr.FailOnOutage()
			s.busy = platform.Busy(err)
			s.status.Busy = s.busy
			if s.busy {
				s.warnf("%s. The results were not uploaded; the local reports are written.", busyNotJudged)
			}
			s.savePending(ctisJSON)
			s.saveStatus()
			// In a shared run the gate job uploads a kept report again, and
			// fails if OpenCTEM is still down: this job does not need to.
			if s.status.FailOnOutage && platform.Unreachable(err) && (!s.f.aggregate || s.status.Pending == "") {
				return notJudgedByPolicy(s.stderr, s.busy)
			}
			switch {
			case s.busy && (s.f.onUploadError == "warn" || (s.f.onUploadError == "" && s.f.aggregate)):
				s.warnf("This job is not failed for it (--on-upload-error warn)%s.", pendingNote(s.status.Pending))
				return s.localGate("")
			case s.busy && s.f.onUploadError == "":
				s.warnf("A busy OpenCTEM does not fail the build (set OPENCTEM_ON_UPLOAD_ERROR=fail to fail it).")
				return s.outageGate("OpenCTEM is busy")
			case s.f.onUploadError == "warn" || (s.f.onUploadError == "" && s.f.aggregate):
				s.warnf("THE RESULTS WERE NOT UPLOADED TO OPENCTEM. The local reports are written%s; the job passes (--on-upload-error warn).",
					pendingNote(s.status.Pending))
				return s.localGate("")
			case s.f.onUploadError == "" && platform.Unreachable(err):
				s.warnf("THE RESULTS WERE NOT UPLOADED: OpenCTEM could not be reached. The local reports are written; " +
					"an OpenCTEM outage does not fail the build (set OPENCTEM_ON_UPLOAD_ERROR=fail to fail it).")
				return s.outageGate("OpenCTEM could not be reached")
			}
			if h := platform.TrustHint(err); h != "" {
				_, _ = fmt.Fprintf(s.stderr, "Fix: %s\n", h)
			}
			return s.localGate("the upload failed")
		}
		s.status.Pushed = true
		s.status.Upload = uploadDone
		s.status.FailOnOutage = s.pr.FailOnOutage()
		info := s.pr.Info()
		s.logf("Uploaded to OpenCTEM run %s (%s @ %s): %d finding(s) new, %d updated",
			info.RunID, platform.Sanitize(info.Repository), short(info.CommitSHA), up.FindingsCreated, up.FindingsUpdated)
		if up.Parts > 1 {
			s.logf("[%s] the report was large and went up in %d parts", s.c.Name, up.Parts)
		}
		if up.KnownIncomplete {
			s.warnf("OpenCTEM stored the report, but its full list of already-decided results could not be read; " +
				"this output may still show some of them (the platform's verdict is not affected)")
		}
		var hidden map[string]int
		shown, hidden = withoutKnown(report, up.Known)
		if n := len(report.Findings) - len(shown.Findings); n > 0 {
			s.logf("[%s] %d result(s) already decided on OpenCTEM are not counted here (%s): SARIF marks them suppressed, the merge request report leaves them out, and the platform still records them",
				s.c.Name, n, decisionCounts(hidden))
		}
		decided = decidedJustifications(report, up.Known)
	}
	// The local tally, the summary and the merge request report show what
	// still needs a decision. SARIF keeps every result and marks the decided
	// ones suppressed, so a code host shows them as dismissed, not fixed. The
	// CTIS file keeps every result.
	s.status.Tally = gate.TallyReport(shown)
	s.printSummary(shown)
	s.printHidden(report, up)
	if err := s.writeOutputs(report, shown, decided, ctisJSON, known, start); err != nil {
		return s.fail(ctx, err)
	}
	s.status.OK = true
	s.saveStatus()

	if s.pr != nil && !s.f.aggregate {
		return s.platformGate(ctx, 0)
	}
	if s.f.aggregate {
		s.logf("Aggregate mode: the final gate job decides.")
		return gate.ExitPass
	}
	return s.localGate("")
}

// allHistory reports whether a secrets scan covers every commit of the
// history (--secrets-history all): only outside a pull or merge request,
// which scans its own commits, and only for the whole repository.
func (s *scanJob) allHistory(ctx context.Context, targetRel string) (bool, error) {
	if s.c.Name != "secrets" || s.f.history != "all" {
		return false, nil
	}
	if targetRel != "." {
		return false, errors.New("--secrets-history all scans the whole repository: remove --target")
	}
	if s.info.PullRequest != "" {
		s.logf("[%s] --secrets-history all is not used on a pull or merge request: it scans the change's commits", s.c.Tool)
		return false, nil
	}
	dir := s.info.Workspace
	n, err := s.git()(ctx, dir, "rev-list", "--count", "HEAD")
	if err != nil {
		return false, errors.New("--secrets-history all needs the git history of the checkout, and git could not read it")
	}
	s.logf("[%s] every commit of the history (%s commits reachable from HEAD), not only the checked-out files", s.c.Tool, n)
	if sh, err := s.git()(ctx, dir, "rev-parse", "--is-shallow-repository"); err == nil && sh == "true" {
		s.warnf("the clone is shallow: only the fetched commits are scanned. Clone the full history " +
			"(GitLab: GIT_DEPTH: \"0\"; GitHub: actions/checkout with fetch-depth: 0)")
	}
	return true, nil
}

// openRun decides whether the results go to the platform: only with an
// OIDC identity, never from a fork and never when --no-push is set. A job
// that names a tenant but cannot report fails closed (an error), unless
// OPENCTEM_ENFORCE=false: a forgotten id-token permission must not turn into
// a green pipeline that reported nothing.
func (s *scanJob) openRun() error {
	if s.f.noPush {
		s.status.Upload, s.status.UploadReason = uploadSkipped, "no_push"
		return nil
	}
	tenant := strings.TrimSpace(s.e.getenv(platform.EnvTenantID))
	if s.info.Fork {
		if tenant != "" {
			s.warnf("this change comes from a fork: results are not uploaded and no credential is used (scan only)")
		}
		s.status.Upload, s.status.UploadReason = uploadSkipped, "fork"
		return nil
	}
	if s.info.PullRequestTarget {
		s.warnf("pull_request_target runs with the base repository's credentials; prefer pull_request")
	}
	cfg := platform.ConfigFromEnv(s.e.getenv)
	cfg.Aggregate = s.f.aggregate
	cfg.UserAgent = "openctem-ci/" + Version
	cfg.OnBusyWait = noteBusy(s.stderr)
	pr, err := platform.New(cfg)
	if err != nil {
		if tenant == "" {
			s.status.Upload, s.status.UploadReason = uploadSkipped, "no_tenant"
			return nil // local use: no tenant, nothing to report
		}
		rerr := reportingError(err, nonEmpty(cfg.IDTokenVar, platform.DefaultIDTokenVar))
		if enforced(s.e.getenv) {
			return rerr
		}
		s.status.Upload, s.status.UploadReason = uploadSkipped, errorClass(rerr)
		s.warnf("%s; scan only (%s=false)", platform.Sanitize(rerr.Error()), envEnforce)
		return nil
	}
	s.pr = pr
	return nil
}

func (s *scanJob) convert(ctx context.Context, res *scanner.Result, secretKey []byte, known []string, targetAbs, targetRel string) (*ctis.Report, error) {
	if len(secretKey) < fingerprint.MinSecretKeyBytes {
		secretKey = nil // too short to be a key: no fingerprint rather than a weak one
	}
	opts := importer.Options{Format: res.Format, ToolName: res.Tool, Channel: ctis.ChannelScanner, SecretKey: secretKey}
	if s.c.Target == capability.TargetRepository {
		opts.Repository, opts.Branch, opts.CommitSHA = s.info.Repository, s.info.Branch, s.info.Commit
	}
	// An image scan names no repository to the importer: it files the
	// findings on the scanned image, with the registry digest trivy reports
	// (scope.Apply then keeps the image asset only when its digest is known).
	out, err := importer.Parse(ctx, bytes.NewReader(res.Output), opts)
	if err != nil {
		return nil, fmt.Errorf("read the %s report: %w", res.Tool, err)
	}
	for _, is := range out.Issues {
		s.warnf("[%s] %s", res.Tool, platform.Sanitize(is.String()))
	}
	r := out.Report
	if res.Format == importer.FormatTrivy && s.c.Target == capability.TargetRepository {
		locateTrivyTargets(r)
	}
	if s.c.Name == "sca" {
		if n := keepFindingDependencies(r); n > 0 {
			s.logf("[%s] %d package(s) without a finding are not uploaded", s.c.Name, n)
		}
	}
	st := scope.Apply(r, scope.Options{Repository: s.info.Repository, TargetRel: targetRel, TargetAbs: targetAbs,
		RepositoryPaths: s.c.Target == capability.TargetRepository, Image: strings.TrimSpace(s.f.image)})
	if st.PathsCleared > 0 {
		s.warnf("%d file path(s) pointed outside the repository and were removed", st.PathsCleared)
	}
	redact.Report(r, known)
	// SAST: the hash of the flagged lines, so the platform keys the finding
	// on its code (a line shift keeps its triage); the code itself stays here.
	if s.c.Name == "sast" && s.info.Workspace != "" {
		codehash.Fill(r, s.info.Workspace)
		// Inline ignore comments and the ignore file are claims: marked and
		// listed for OpenCTEM, which asks the security team (internal/claims).
		if n := claims.MarkInline(r, s.info.Workspace); n > 0 {
			s.logf("[%s] %d result(s) carry an inline ignore comment: reported anyway; OpenCTEM asks for a review", s.c.Name, n)
		}
		if n := claims.SetIgnorePatterns(r, claims.IgnorePatterns(s.info.Workspace)); n > 0 {
			s.logf("[%s] %s is not applied: its %d pattern(s) go to OpenCTEM as requests", s.c.Name, claims.IgnoreFile, n)
		}
	}
	// SAST and IaC: the flagged lines and five lines around every location
	// (the finding, its related locations, each data flow step), read from
	// the checked-out tree so the finding shows its code. After codehash:
	// the key stays the hash of the unmasked code.
	if codeSnippets(s.c.Name, s.e.getenv) && s.info.Workspace != "" {
		if st, err := fillCode(r, s.info.Workspace, known); err != nil {
			s.warnf("[%s] the code of the results is not shown: %s", s.c.Name, platform.Sanitize(err.Error()))
		} else {
			s.logCode(st)
		}
	}

	if r.Tool == nil {
		r.Tool = &ctis.Tool{Name: res.Tool}
	}
	if r.Tool.Version == "" {
		r.Tool.Version = res.Version
	}
	if res.Rules != nil {
		r.Tool.Content = append(r.Tool.Content, ctis.ToolContent{Name: scanner.RulesContentName, SHA256: res.Rules.SHA256})
	}
	// The capability this job implements: a hint the platform reads from
	// the io.openctem extension (it files the report under the capability of
	// the run it is bound to, never under this value alone).
	r.Metadata.Extensions.Set(ctis.OpenCTEMNamespace, "capability", s.c.ID)
	r.Metadata.Channel = ctis.ChannelScanner
	r.Metadata.DurationMs = int(res.Duration.Milliseconds())
	// The job ran one capability: a tool that does several (trivy) claims
	// only the technique of the one this report answers.
	if t := techniques(s.c.Name); t != nil {
		r.Tool.Techniques = t
	}
	if s.info.Branch != "" {
		r.Metadata.Branch = &ctis.BranchInfo{Name: s.info.Branch, CommitSHA: s.info.Commit, BaseBranch: s.info.TargetBranch,
			IsDefaultBranch: s.info.PullRequest == "" && s.info.DefaultBranch != "" && s.info.Branch == s.info.DefaultBranch}
	}
	// Full coverage for a whole-repository scan of a pushed branch (no pull
	// request); anything else is partial (fail safe), and a scan against a
	// merge base is marked incremental after (markIncremental). The job says
	// what it scanned; the platform decides what that proves: it trusts a
	// full scan only on the default branch or a protected one. The
	// repository is the target that ended done.
	r.Metadata.CoverageType = ctis.CoveragePartial
	if r.Metadata.Branch != nil && s.info.PullRequest == "" && targetRel == "." && s.c.Target == capability.TargetRepository {
		r.Metadata.CoverageType = ctis.CoverageFull
	}
	setTarget(r, ctis.TargetDone, "")
	if err := r.Validate(); err != nil {
		return nil, fmt.Errorf("the %s report is not valid CTIS %s: %w", res.Tool, ctis.SchemaVersion, err)
	}
	return r, nil
}

// writeOutputs writes the job's files: the CTIS file (every result, as
// uploaded), SARIF (every result of report, those in decided marked
// suppressed with their justification) and the merge request report (shown:
// what still needs a decision; its format has no dismissed state).
func (s *scanJob) writeOutputs(report, shown *ctis.Report, decided map[int]string, ctisJSON []byte, known []string, start time.Time) error {
	write := func(path string, data []byte) error {
		if err := redact.Check(data, known); err != nil {
			return err
		}
		if dir := filepath.Dir(path); dir != "" {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return err
			}
		}
		if err := os.WriteFile(path, data, 0o644); err != nil { // #nosec G306 -- a CI report artifact, secrets masked and checked
			return err
		}
		s.logf("Wrote %s", path)
		return nil
	}
	if s.f.ctisOut != "" {
		if err := write(s.f.ctisOut, ctisJSON); err != nil {
			return err
		}
	}
	if s.f.sarifOut != "" {
		log, st := sarif.FromReports([]*ctis.Report{report}, sarif.Options{Category: s.c.Name, Decided: decided})
		data, err := log.Marshal()
		if err != nil {
			return err
		}
		if err := write(s.f.sarifOut, data); err != nil {
			return err
		}
		if st.NoLocation > 0 || st.Truncated > 0 {
			s.logf("  SARIF: %d result(s); %d without a file and %d over the limit are only in OpenCTEM", st.Written, st.NoLocation, st.Truncated)
		}
	}
	if s.f.gitlabOut != "" {
		gr, _, err := gitlab.FromReport(shown, gitlab.Options{Type: s.c.GitLabReport, AnalyzerVersion: Version,
			Commit: s.info.Commit, Image: strings.TrimSpace(s.f.image), OperatingSystem: operatingSystem(report),
			Start: start, End: time.Now()})
		if err != nil {
			return err
		}
		data, err := gr.Marshal()
		if err != nil {
			return err
		}
		if err := write(s.f.gitlabOut, data); err != nil {
			return err
		}
	}
	return nil
}

// locateTrivyTargets gives a trivy file-system finding the file it was
// found in (the manifest, lock file or configuration file trivy names as
// the result target) when the finding has no location: code hosts and
// GitLab place every finding on a file. The path is normalized and kept
// inside the repository by scope.Apply afterwards.
// withoutKnown returns report without the results OpenCTEM says are already
// decided, and how many of each decision it left out. Indexes outside the
// report are ignored. The report itself is not changed.
func withoutKnown(report *ctis.Report, known []platform.Known) (*ctis.Report, map[string]int) {
	if len(known) == 0 || report == nil {
		return report, nil
	}
	skip := make(map[int]string, len(known))
	for _, k := range known {
		if k.Index >= 0 && k.Index < len(report.Findings) {
			skip[k.Index] = k.Decision
		}
	}
	if len(skip) == 0 {
		return report, nil
	}
	shown := *report
	shown.Findings = make([]ctis.Finding, 0, len(report.Findings)-len(skip))
	counts := map[string]int{}
	for i, f := range report.Findings {
		if d, ok := skip[i]; ok {
			counts[d]++
			continue
		}
		shown.Findings = append(shown.Findings, f)
	}
	return &shown, counts
}

// decisionCounts renders {"false_positive": 2, "accepted": 1} as
// "2 false positive, 1 accepted", in a stable order.
func decisionCounts(c map[string]int) string {
	keys := make([]string, 0, len(c))
	for k := range c {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%d %s", c[k], strings.ReplaceAll(platform.Sanitize(k), "_", " ")))
	}
	return strings.Join(parts, ", ")
}

func locateTrivyTargets(r *ctis.Report) {
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.Location != nil && f.Location.Path != "" {
			continue
		}
		t := strings.TrimSpace(f.SourceExtra["target"])
		if t == "" || t == "." {
			continue
		}
		if f.Location == nil {
			f.Location = &ctis.FindingLocation{}
		}
		f.Location.Path = t
	}
}

// operatingSystem is the image's operating system as the scanner reported it.
func operatingSystem(r *ctis.Report) string {
	if r == nil {
		return ""
	}
	for _, a := range r.Assets {
		if a.Type != ctis.AssetTypeContainerImage {
			continue
		}
		for _, t := range a.Technologies {
			if slices.Contains(t.Categories, "operating-system") {
				return t.Name
			}
		}
	}
	return ""
}

func (s *scanJob) printSummary(r *ctis.Report) {
	t := s.status.Tally
	keys := make([]string, 0, len(t.Severity))
	for k := range t.Severity {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s %d", k, t.Severity[k]))
	}
	s.logf("[%s] %d finding(s)%s", s.c.Name, len(r.Findings), parenthesize(strings.Join(parts, ", ")))
	if p := s.e.getenv("GITHUB_STEP_SUMMARY"); p != "" {
		appendStepSummary(p, s.c, t, s.status.UnusedConfig)
	}
}

// fail records a failed scan. In aggregate mode the final gate job counts
// it; otherwise the platform run (when there is one) records the failure,
// and the job exits 2: a failed scan never passes.
func (s *scanJob) fail(ctx context.Context, err error) int {
	_, _ = fmt.Fprintf(s.stderr, "Error: %s\n", platform.Sanitize(err.Error()))
	s.status.OK = false
	s.status.Error = truncate(platform.Sanitize(err.Error()), 300)
	if errors.Is(err, redact.ErrSecretInOutput) {
		s.status.Error = "secret redaction check failed"
	}
	var cre *cannotReportError
	if errors.As(err, &cre) {
		s.status.Error = cre.short
	}
	s.status.ErrorClass = errorClass(err)
	if s.status.Upload == "" {
		// Nothing went up for this capability: the scan failed before the
		// upload, or the job cannot report.
		s.status.Upload, s.status.UploadReason = uploadFailed, "scan_failed"
		if cre != nil {
			s.status.UploadReason = cre.class
		}
	}
	s.saveStatus()
	if s.pr != nil && !s.f.aggregate {
		if v, perr := s.pr.Evaluate(ctx, 1, s.status.capabilityState()); perr == nil {
			platform.WriteVerdict(s.stdout, v)
		}
	}
	return gate.ExitError
}

// savePending keeps the CTIS report next to the status file, so the gate
// job uploads it with its own token into the same run. The report already
// passed the raw-secret check (redact.Check) and holds what the SARIF and
// GitLab reports hold.
func (s *scanJob) savePending(ctisJSON []byte) {
	if s.f.statusOut == "" || !s.f.aggregate {
		return
	}
	name := s.c.Name + pendingSuffix
	dir := filepath.Dir(s.f.statusOut)
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		s.warnf("could not keep the report for the gate job: %v", err)
		return
	}
	if err := os.WriteFile(path, ctisJSON, 0o644); err != nil { // #nosec G306 -- a CI artifact like the SARIF report
		s.warnf("could not keep the report for the gate job: %v", err)
		return
	}
	s.status.Pending = name
}

func pendingNote(pending string) string {
	if pending == "" {
		return ""
	}
	return " and the gate job will upload them with its own token"
}

func (s *scanJob) saveStatus() {
	if s.f.statusOut == "" {
		return
	}
	if err := writeStatus(s.f.statusOut, s.status); err != nil {
		s.warnf("could not write the status file: %v", err)
	}
}

// platformGate asks the platform for the verdict; the local gate decides
// only when the platform cannot be reached.
func (s *scanJob) platformGate(ctx context.Context, failures int) int {
	v, err := s.pr.Evaluate(ctx, failures, s.status.capabilityState())
	if err != nil {
		s.busy = platform.Busy(err)
		what := "the OpenCTEM gate could not be reached"
		if s.busy {
			what = busyNotJudged
		}
		s.warnf("%s: %s", what, platform.Sanitize(err.Error()))
		if s.pr.FailOnOutage() && platform.Unreachable(err) {
			return notJudgedByPolicy(s.stderr, s.busy)
		}
		if s.f.onUploadError != "fail" && platform.Unreachable(err) {
			if s.busy {
				s.warnf("THE VERDICT IS NOT KNOWN: a busy OpenCTEM does not fail the build (set OPENCTEM_ON_UPLOAD_ERROR=fail to fail it); the results are uploaded")
				return s.outageGate("OpenCTEM is busy")
			}
			s.warnf("THE VERDICT IS NOT KNOWN: an OpenCTEM outage does not fail the build (set OPENCTEM_ON_UPLOAD_ERROR=fail to fail it); the results are uploaded")
			return s.outageGate("the platform gate is unreachable")
		}
		if s.busy {
			return s.localGate("OpenCTEM is busy")
		}
		return s.localGate("the platform gate is unreachable")
	}
	platform.WriteVerdict(s.stdout, v)
	if v.Failed() {
		return gate.ExitFail
	}
	return gate.ExitPass
}

// outageGate decides when OpenCTEM is down: --fail-on when it is set,
// otherwise the job passes (an outage of the platform is not the build's
// fault; the log says nothing was judged).
func (s *scanJob) outageGate(why string) int {
	if s.f.failOn != "" {
		return s.localGate(why)
	}
	if s.busy {
		s.logf("%s, and no --fail-on threshold is set.", busyNotJudged)
		return gate.ExitPass
	}
	s.logf("No verdict: %s and no --fail-on threshold is set; the job passes.", why)
	return gate.ExitPass
}

// localGate applies --fail-on. Without a threshold there is no gate: a
// scan-only run passes, and a run that wanted the platform's verdict and
// could not get it is an error.
func (s *scanJob) localGate(why string) int {
	if s.f.failOn == "" {
		if why != "" {
			_, _ = fmt.Fprintf(s.stderr, "Error: %s and no --fail-on threshold is set\n", why)
			return gate.ExitError
		}
		return gate.ExitPass
	}
	if why != "" {
		s.logf("Falling back to the local gate (--fail-on %s): %s", s.f.failOn, why)
	}
	r, err := gate.Decide(s.status.Tally, s.f.failOn)
	if err != nil {
		_, _ = fmt.Fprintf(s.stderr, "Error: %v\n", err)
		return gate.ExitError
	}
	return printLocalGate(s.stdout, r, s.busy)
}

func appendStepSummary(path string, c capability.Capability, t gate.Tally, unused []string) {
	f, err := os.OpenFile(filepath.Clean(path), os.O_APPEND|os.O_WRONLY, 0) // #nosec G304 -- the runner's summary file
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	var b strings.Builder
	fmt.Fprintf(&b, "### OpenCTEM %s (%s)\n\n| Severity | Findings |\n|---|---|\n", c.Name, c.Tool)
	for _, k := range []string{"critical", "high", "medium", "low", "info", "unknown"} {
		if n := t.Severity[k]; n > 0 {
			fmt.Fprintf(&b, "| %s | %d |\n", k, n)
		}
	}
	fmt.Fprintf(&b, "| **total** | **%d** |\n\n", t.Total())
	if len(unused) > 0 {
		fmt.Fprintf(&b, "%s\n\n", unusedConfigNote(unused))
	}
	_, _ = f.WriteString(b.String())
}

// unusedConfigNote says which files of the repository had no effect.
func unusedConfigNote(files []string) string {
	return "the repository contains its own scanner configuration or ignore file (" + strings.Join(files, ", ") +
		"); it was not used. Request exceptions in .openctem.yml or in OpenCTEM"
}

// unusedConfigKey is where a report names those files.
const unusedConfigKey = "unused_config"

func markUnusedConfig(r *ctis.Report, files []string) {
	if len(files) == 0 {
		return
	}
	if r.Metadata.Properties == nil {
		r.Metadata.Properties = ctis.Properties{}
	}
	r.Metadata.Properties[unusedConfigKey] = files
}

func parenthesize(s string) string {
	if s == "" {
		return ""
	}
	return " (" + s + ")"
}

func short(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

func nonEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func nonEmptyEnv(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return strings.TrimSpace(v)
}

// secretFormat reports whether the scanner output carries raw secrets the
// importer fingerprints under the run's key.
func secretFormat(f importer.Format) bool {
	return f == importer.FormatBetterleaks || f == importer.FormatGitleaks
}

// techniques are the detection techniques of a capability.
func techniques(capName string) []ctis.Technique {
	switch capName {
	case "sast":
		return []ctis.Technique{ctis.TechniqueSAST}
	case "sca":
		return []ctis.Technique{ctis.TechniqueSCA}
	case "secrets":
		return []ctis.Technique{ctis.TechniqueSecret}
	case "iac":
		return []ctis.Technique{ctis.TechniqueIaC}
	case "container":
		return []ctis.Technique{ctis.TechniqueContainer}
	}
	return nil
}

// setTarget records how the job's one target (the repository, or the scanned
// image) ended. Without a repository there is no target to name.
func setTarget(r *ctis.Report, state ctis.TargetState, class ctis.TargetClass) {
	r.Metadata.Targets = nil
	for _, a := range r.Assets {
		if a.Type != ctis.AssetTypeRepository && a.Type != ctis.AssetTypeContainerImage {
			continue
		}
		t := ctis.TargetOutcome{Target: a.Value, Kind: a.Type, State: state, Class: class}
		if state == ctis.TargetFailed {
			t.Cause = ctis.TargetCauseSensor
		}
		r.Metadata.Targets = append(r.Metadata.Targets, t)
	}
}

// markIncremental marks a report incremental when its scan ran against a
// merge base (baseline is a commit id): it reports only what the change
// added, never the whole repository, so the platform neither takes its order
// of identical snippets for the file's (twin snippets) nor resolves what it
// did not report. Any other report keeps its coverage.
func markIncremental(r *ctis.Report, baseline string) {
	if r != nil && scanner.CommitID(baseline) {
		r.Metadata.CoverageType = ctis.CoverageIncremental
	}
}
