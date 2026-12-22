package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A repository that carries its own ignore file is told that it has no
// effect: in the job's log, its status, the step summary, the report and the
// gate job.
func TestUnusedConfigIsNamed(t *testing.T) {
	h := setup(t)
	if err := os.WriteFile(filepath.Join(h.ws, ".gitleaksignore"), []byte("app/config.py:generic-api-key:1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	summary := filepath.Join(t.TempDir(), "summary.md")
	if err := os.WriteFile(summary, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h.env["GITHUB_STEP_SUMMARY"] = summary
	status := filepath.Join(h.out, "secrets.status.json")
	_, _, stderr := h.run("scan", "--capability", "secrets", "--no-push", "--status", status, "--ctis", filepath.Join(h.out, "r.json"))
	const note = "ignore file (.gitleaksignore); it was not used"
	if !strings.Contains(stderr, note) {
		t.Errorf("the log does not name the file:\n%s", stderr)
	}
	b, _ := os.ReadFile(summary)
	if !strings.Contains(string(b), note) {
		t.Errorf("the summary does not name the file:\n%s", b)
	}
	if s := h.file("r.json"); !strings.Contains(s, `"unused_config":[".gitleaksignore"]`) {
		t.Errorf("the report does not name the file:\n%.600s", s)
	}
	_, stdout, _ := h.run("gate", "--status-dir", h.out, "--expect", "secrets", "--no-push")
	if !strings.Contains(stdout, note) {
		t.Errorf("the gate does not name the file:\n%s", stdout)
	}
	if err := os.WriteFile(status, []byte(`{"capability":"secrets","ok":true,"unused_config":["::error::x"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readStatus(status); err == nil {
		t.Error("a status with a forged file name was read")
	}
}
