package main

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An OpenCTEM outage never fails the customer's build unless the pipeline
// asks for it (OPENCTEM_ON_UPLOAD_ERROR=fail): the job passes with a loud
// warning, or the local gate decides when --fail-on is set. A refusal (a
// configuration error) still fails.
func TestStandaloneScanPassesOnPlatformOutage(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(h *harness)
	}{
		{"every request 503", func(h *harness) { h.p.down = http.StatusServiceUnavailable }},
		{"every request 502", func(h *harness) { h.p.down = http.StatusBadGateway }},
		{"upload 500", func(h *harness) { h.p.downUploads = http.StatusInternalServerError }},
		{"verdict 504", func(h *harness) { h.p.downEvaluate = http.StatusGatewayTimeout }},
		{"connection refused", func(h *harness) { h.env["OPENCTEM_API_URL"] = closedURL(t) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := setup(t)
			h.env["OPENCTEM_RETRIES"] = "0"
			tc.set(h)
			status := filepath.Join(h.out, "secrets.status.json")
			code, stdout, stderr := h.run("scan", "--capability", "secrets", "--status", status,
				"--gitlab-report", filepath.Join(h.out, "gl.json"))
			if code != 0 || !strings.Contains(stderr, "outage does not fail the build") {
				t.Fatalf("exit %d, want 0 with the outage warning\n%s\n%s", code, stdout, stderr)
			}
			if !strings.Contains(h.file("gl.json"), "secret_detection") {
				t.Fatal("the local report was not written")
			}
			// Asked to fail on an outage, it fails.
			h.env["OPENCTEM_ON_UPLOAD_ERROR"] = "fail"
			if code, _, stderr := h.run("scan", "--capability", "secrets"); code != 2 {
				t.Fatalf("OPENCTEM_ON_UPLOAD_ERROR=fail: exit %d, want 2\n%s", code, stderr)
			}
			// With a threshold, the local gate decides (the fixture holds a
			// secret, which the local gate counts as high or above).
			delete(h.env, "OPENCTEM_ON_UPLOAD_ERROR")
			if code, stdout, stderr := h.run("scan", "--capability", "secrets", "--fail-on", "low"); code != 1 {
				t.Fatalf("--fail-on low during an outage: exit %d, want 1\n%s\n%s", code, stdout, stderr)
			}
		})
	}
}

// A refused token and a rejected upload are not outages: the job fails.
func TestStandaloneScanFailsOnRefusal(t *testing.T) {
	h := setup(t)
	h.p.refuseExchange = true
	if code, _, stderr := h.run("scan", "--capability", "secrets"); code != 2 {
		t.Fatalf("refused exchange: exit %d, want 2\n%s", code, stderr)
	}
	h = setup(t)
	h.p.rejectUploads = true
	if code, _, stderr := h.run("scan", "--capability", "secrets"); code != 2 {
		t.Fatalf("rejected upload: exit %d, want 2\n%s", code, stderr)
	}
}

// The gate job of an aggregate pipeline: with OpenCTEM down, the scan jobs
// keep their reports, the gate cannot upload them nor ask for a verdict, and
// the pipeline passes with the warning, or the local gate decides. A scan
// that failed still fails the gate.
func TestGatePassesOnPlatformOutage(t *testing.T) {
	h := setup(t)
	h.env["OPENCTEM_RETRIES"] = "0"
	h.p.down = http.StatusServiceUnavailable
	st := filepath.Join(h.out, "statuses")
	if code, stdout, stderr := h.run("scan", "--capability", "secrets", "--aggregate",
		"--status", filepath.Join(st, "secrets.status.json")); code != 0 {
		t.Fatalf("aggregate scan during an outage: exit %d\n%s\n%s", code, stdout, stderr)
	}
	code, stdout, stderr := h.run("gate", "--status-dir", st, "--expect", "secrets")
	if code != 0 || !strings.Contains(stderr, "outage does not fail the build") {
		t.Fatalf("gate during an outage: exit %d, want 0\n%s\n%s", code, stdout, stderr)
	}
	if code, stdout, stderr := h.run("gate", "--status-dir", st, "--expect", "secrets", "--fail-on", "low"); code != 1 {
		t.Fatalf("gate --fail-on low during an outage: exit %d, want 1 (local gate on the kept results)\n%s\n%s", code, stdout, stderr)
	}
	if code, _, _ := h.run("gate", "--status-dir", st, "--expect", "secrets", "--on-upload-error", "fail"); code != 2 {
		t.Fatalf("gate --on-upload-error fail during an outage: exit %d, want 2", code)
	}
	// OpenCTEM answers the verdict again but still cannot take the kept
	// report: its failing verdict is only the missing capability.
	h.p.down, h.p.downUploads = 0, http.StatusServiceUnavailable
	if code, stdout, stderr := h.run("gate", "--status-dir", st, "--expect", "secrets"); code != 0 || !strings.Contains(stderr, "could not receive while it was down") {
		t.Fatalf("gate with the uploads down: exit %d, want 0\n%s\n%s", code, stdout, stderr)
	}
	// A failing verdict that names no reason is never waived.
	h.p.noReasons = true
	if code, _, _ := h.run("gate", "--status-dir", st, "--expect", "secrets"); code != 1 {
		t.Fatalf("gate with a failing verdict without reasons: exit %d, want 1", code)
	}
	h.p.noReasons = false
	// A blocking finding fails it, outage or not.
	h.p.blocking = 1
	if code, _, _ := h.run("gate", "--status-dir", st, "--expect", "secrets"); code != 1 {
		t.Fatalf("gate with a blocking finding: exit %d, want 1", code)
	}
	h.p.blocking, h.p.down, h.p.downUploads = 0, http.StatusServiceUnavailable, 0
	// A capability whose scan failed (or never reported) is not an outage.
	if code, _, _ := h.run("gate", "--status-dir", st, "--expect", "secrets,sca"); code != 2 {
		t.Fatalf("gate with a missing capability during an outage: exit %d, want 2", code)
	}
	if err := os.WriteFile(filepath.Join(st, "sast.status.json"), []byte(`{"capability":"sast","tool":"opengrep","ok":false,"error":"opengrep failed"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := h.run("gate", "--status-dir", st, "--expect", "secrets,sast"); code != 2 {
		t.Fatalf("gate with a failed scan during an outage: exit %d, want 2", code)
	}
}

// closedURL is a loopback URL nothing listens on.
func closedURL(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return "http://" + addr
}

// upload: an outage warns and passes by default, fails when asked to.
func TestUploadPassesOnPlatformOutage(t *testing.T) {
	h := setup(t)
	h.env["OPENCTEM_RETRIES"] = "0"
	h.p.down = http.StatusServiceUnavailable
	f := h.report("scan.sarif", sarifReport)
	if code, stdout, stderr := h.run("upload", f); code != 0 || !strings.Contains(stderr, "outage does not fail the build") {
		t.Fatalf("upload during an outage: exit %d\n%s\n%s", code, stdout, stderr)
	}
	if code, _, _ := h.run("upload", "--on-upload-error", "fail", f); code != 2 {
		t.Fatalf("upload --on-upload-error fail during an outage: exit %d, want 2", code)
	}
	h.p.down = 0
	h.p.downUploads = http.StatusBadGateway
	if code, stdout, stderr := h.run("upload", "--gate", f); code != 0 || !strings.Contains(stderr, "outage does not fail the build") {
		t.Fatalf("upload --gate with the uploads down: exit %d\n%s\n%s", code, stdout, stderr)
	}
}
