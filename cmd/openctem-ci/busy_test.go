package main

import (
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const wantNotJudged = "Not judged yet: OpenCTEM is busy"

// saysPass matches a claim that the change or the job passed.
var saysPass = regexp.MustCompile(`(?i)\bpass(ed|es)?\b|No gate:`)

// A job that gave up waiting for a busy platform never says it passed: by
// default it ends with exit 0 and "not judged yet", in an organization that
// does not let unjudged changes pass with exit 2.
func TestGivenUpNeverPrintsPass(t *testing.T) {
	type where struct {
		name string
		set  func(p *fakePlatform)
	}
	sites := []where{
		{"sign-in", func(p *fakePlatform) { p.down = http.StatusTooManyRequests }},
		{"upload", func(p *fakePlatform) { p.downUploads = http.StatusTooManyRequests }},
		{"verdict", func(p *fakePlatform) { p.downEvaluate = http.StatusServiceUnavailable }},
	}
	check := func(t *testing.T, want int, code int, stdout, stderr string) {
		t.Helper()
		all := stdout + stderr
		if code != want || !strings.Contains(all, wantNotJudged) {
			t.Fatalf("exit %d, want %d with %q\n%s\n%s", code, want, wantNotJudged, stdout, stderr)
		}
		if m := saysPass.FindString(all); m != "" {
			t.Fatalf("the log says %q\n%s\n%s", m, stdout, stderr)
		}
		if strings.Contains(all, "could not be reached") {
			t.Fatalf("busy is reported as an outage\n%s\n%s", stdout, stderr)
		}
	}
	newBusy := func(t *testing.T) *harness {
		h := setup(t)
		h.env["OPENCTEM_RETRIES"] = "0"
		h.env["OPENCTEM_GATE_WAIT"] = "0"
		h.p.retryAfter = "30"
		return h
	}
	for _, s := range sites {
		for _, tc := range []struct {
			name string
			args []string
			env  map[string]string
			want int
		}{
			{"scan", nil, nil, 0},
			{"warn", nil, map[string]string{"OPENCTEM_ON_UPLOAD_ERROR": "warn"}, 0},
			{"a local threshold with nothing to block", []string{"--fail-on", "critical"}, nil, 0},
			{"shared run", []string{"--aggregate"}, nil, 0},
		} {
			// A shared run's scan job asks for no verdict.
			if s.name == "verdict" && tc.name == "shared run" {
				continue
			}
			t.Run(s.name+", "+tc.name, func(t *testing.T) {
				h := newBusy(t)
				for k, v := range tc.env {
					h.env[k] = v
				}
				s.set(h.p)
				code, stdout, stderr := h.run(append([]string{"scan", "--capability", "secrets"}, tc.args...)...)
				check(t, tc.want, code, stdout, stderr)
			})
		}
		t.Run(s.name+", gate job", func(t *testing.T) {
			h := newBusy(t)
			s.set(h.p)
			st := filepath.Join(h.out, "statuses")
			h.run("scan", "--capability", "secrets", "--aggregate", "--status", filepath.Join(st, "secrets.status.json"))
			for _, args := range [][]string{nil, {"--fail-on", "critical"}, {"--on-upload-error", "warn"}} {
				code, stdout, stderr := h.run(append([]string{"gate", "--status-dir", st, "--expect", "secrets"}, args...)...)
				// The verdict line of a platform that answers is its own.
				check(t, 0, code, stdout, stderr)
			}
		})
		t.Run(s.name+", upload", func(t *testing.T) {
			h := newBusy(t)
			s.set(h.p)
			f := h.report("scan.sarif", sarifReport)
			if s.name != "verdict" {
				code, stdout, stderr := h.run("upload", f)
				check(t, 0, code, stdout, stderr)
			}
			code, stdout, stderr := h.run("upload", "--gate", f)
			check(t, 0, code, stdout, stderr)
		})
	}
	t.Run("findings that block still block", func(t *testing.T) {
		h := newBusy(t)
		h.p.downUploads = http.StatusTooManyRequests
		code, stdout, stderr := h.run("scan", "--capability", "secrets", "--fail-on", "low")
		if code != 1 || !strings.Contains(stdout+stderr, wantNotJudged) {
			t.Fatalf("exit %d, want 1\n%s\n%s", code, stdout, stderr)
		}
	})
	t.Run("the organization does not let unjudged changes pass", func(t *testing.T) {
		for _, set := range []func(p *fakePlatform){sites[1].set, sites[2].set} {
			h := newBusy(t)
			h.p.failOnOutage = true
			set(h.p)
			code, stdout, stderr := h.run("scan", "--capability", "secrets")
			check(t, 2, code, stdout, stderr)
			f := h.report("scan.sarif", sarifReport)
			code, stdout, stderr = h.run("upload", "--gate", f)
			check(t, 2, code, stdout, stderr)
		}
	})
	t.Run("the pipeline asks to fail", func(t *testing.T) {
		h := newBusy(t)
		h.p.downUploads = http.StatusTooManyRequests
		code, stdout, stderr := h.run("scan", "--capability", "secrets", "--on-upload-error", "fail")
		check(t, 2, code, stdout, stderr)
	})
}
