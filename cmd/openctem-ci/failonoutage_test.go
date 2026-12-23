package main

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

const notJudged = "this change was not judged"

// The organization's gate policy may want a job to fail when OpenCTEM stops
// answering after the job signed in. Neither "warn" nor a local threshold in
// the pipeline changes that.
func TestPolicyFailsAJobOnOutage(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		env  map[string]string
		down func(p *fakePlatform)
	}{
		{"upload", nil, nil, func(p *fakePlatform) { p.downUploads = http.StatusServiceUnavailable }},
		{"verdict", nil, nil, func(p *fakePlatform) { p.downEvaluate = http.StatusGatewayTimeout }},
		{"upload, warn in the pipeline", nil, map[string]string{"OPENCTEM_ON_UPLOAD_ERROR": "warn"},
			func(p *fakePlatform) { p.downUploads = http.StatusBadGateway }},
		{"verdict, warn in the pipeline", nil, map[string]string{"OPENCTEM_ON_UPLOAD_ERROR": "warn"},
			func(p *fakePlatform) { p.downEvaluate = http.StatusBadGateway }},
		{"upload, a local threshold that passes", []string{"--fail-on", "critical"}, nil,
			func(p *fakePlatform) { p.downUploads = http.StatusServiceUnavailable }},
		{"verdict, a local threshold", []string{"--fail-on", "low"}, nil,
			func(p *fakePlatform) { p.downEvaluate = http.StatusServiceUnavailable }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := setup(t)
			h.env["OPENCTEM_RETRIES"] = "0"
			for k, v := range tc.env {
				h.env[k] = v
			}
			h.p.failOnOutage = true
			tc.down(h.p)
			code, stdout, stderr := h.run(append([]string{"scan", "--capability", "secrets",
				"--gitlab-report", filepath.Join(h.out, "gl.json")}, tc.args...)...)
			if code != 2 || !strings.Contains(stderr, notJudged) {
				t.Fatalf("exit %d, want 2 with the reason\n%s\n%s", code, stdout, stderr)
			}
			if !strings.Contains(h.file("gl.json"), "secret_detection") {
				t.Fatal("the local report was not written")
			}
		})
	}
}

// A job that gets no answer at sign-in cannot know the setting, and findings
// that block keep their own exit code.
func TestPolicyOnOutageLimits(t *testing.T) {
	h := setup(t)
	h.env["OPENCTEM_RETRIES"] = "0"
	h.p.failOnOutage, h.p.down = true, http.StatusServiceUnavailable
	if code, _, stderr := h.run("scan", "--capability", "secrets"); code != 0 || !strings.Contains(stderr, "outage does not fail the build") {
		t.Fatalf("no sign-in: exit %d, want 0\n%s", code, stderr)
	}
	h.p.down = 0
	if code, _, stderr := h.run("scan", "--capability", "secrets"); code != 1 || strings.Contains(stderr, notJudged) {
		t.Fatalf("a failing verdict: exit %d, want 1\n%s", code, stderr)
	}
	// A refused upload is no outage: "warn" keeps its meaning for it.
	h.p.rejectUploads = true
	h.env["OPENCTEM_ON_UPLOAD_ERROR"] = "warn"
	if code, _, stderr := h.run("scan", "--capability", "secrets"); code != 0 || strings.Contains(stderr, notJudged) {
		t.Fatalf("a refused upload with warn: exit %d, want 0\n%s", code, stderr)
	}
}

// A shared run: the scan job keeps its report and passes, because the gate
// job uploads it again; the gate job fails when OpenCTEM is still down, also
// when it cannot sign in itself.
func TestPolicyOnOutageSharedRun(t *testing.T) {
	h := setup(t)
	h.env["OPENCTEM_RETRIES"] = "0"
	h.p.failOnOutage, h.p.downUploads = true, http.StatusServiceUnavailable
	st := filepath.Join(h.out, "statuses")
	if code, stdout, stderr := h.run("scan", "--capability", "secrets", "--aggregate",
		"--status", filepath.Join(st, "secrets.status.json")); code != 0 {
		t.Fatalf("scan job: exit %d, want 0\n%s\n%s", code, stdout, stderr)
	}
	gateJob := func(what string, want int, args ...string) {
		t.Helper()
		code, stdout, stderr := h.run(append([]string{"gate", "--status-dir", st, "--expect", "secrets"}, args...)...)
		if code != want || (want == 2) != strings.Contains(stderr, notJudged) {
			t.Fatalf("%s: exit %d, want %d\n%s\n%s", what, code, want, stdout, stderr)
		}
	}
	gateJob("uploads still down", 2)
	h.p.downUploads, h.p.downEvaluate = 0, http.StatusServiceUnavailable
	gateJob("no verdict", 2)
	gateJob("no verdict, warn", 2, "--on-upload-error", "warn")
	gateJob("no verdict, a local threshold that passes", 2, "--fail-on", "critical")
	h.p.downEvaluate, h.p.down = 0, http.StatusServiceUnavailable
	gateJob("the gate job cannot sign in", 2)
	h.p.down, h.p.verdict = 0, "pass"
	gateJob("OpenCTEM answers again", 0)
}

// A scan job of a shared run that cannot keep its report leaves nothing for
// the gate job to upload: it fails itself.
func TestPolicyOnOutageNothingKept(t *testing.T) {
	h := setup(t)
	h.env["OPENCTEM_RETRIES"] = "0"
	h.p.failOnOutage, h.p.downUploads = true, http.StatusServiceUnavailable
	if code, _, stderr := h.run("scan", "--capability", "secrets", "--aggregate"); code != 2 || !strings.Contains(stderr, notJudged) {
		t.Fatalf("exit %d, want 2\n%s", code, stderr)
	}
}

func TestPolicyFailsAnUploadOnOutage(t *testing.T) {
	h := setup(t)
	h.env["OPENCTEM_RETRIES"] = "0"
	h.p.failOnOutage, h.p.downUploads = true, http.StatusBadGateway
	f := h.report("scan.sarif", sarifReport)
	for _, args := range [][]string{{"upload", f}, {"upload", "--gate", f}, {"upload", "--on-upload-error", "warn", f}} {
		if code, stdout, stderr := h.run(args...); code != 2 || !strings.Contains(stderr, notJudged) {
			t.Fatalf("%v with the uploads down: exit %d, want 2\n%s\n%s", args, code, stdout, stderr)
		}
	}
	h.p.downUploads, h.p.downEvaluate = 0, http.StatusServiceUnavailable
	if code, stdout, stderr := h.run("upload", "--gate", f); code != 2 || !strings.Contains(stderr, notJudged) {
		t.Fatalf("no verdict: exit %d, want 2\n%s\n%s", code, stdout, stderr)
	}
}
