package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A semgrep stand-in without a login: every snippet is the placeholder.
const semgrepOut = `{"version":"1.100.0","results":[
 {"check_id":"py.cmdi","path":"app/run.py","start":{"line":5,"col":5,"offset":0},"end":{"line":5,"col":20,"offset":0},
  "extra":{"message":"command injection","severity":"ERROR","lines":"requires login","fingerprint":"requires login","metadata":{}}},
 {"check_id":"py.md5","path":"app/run.py","start":{"line":7,"col":5,"offset":0},"end":{"line":7,"col":20,"offset":0},
  "extra":{"message":"weak hash","severity":"ERROR","lines":"requires login","fingerprint":"requires login","metadata":{}}}
],"errors":[],"paths":{"scanned":["app/run.py"]}}`

func setupSAST(t *testing.T) *harness {
	t.Helper()
	h := setup(t)
	src := "import os, hashlib\n\n\ndef run(cmd):\n    os.system(cmd)\n\n    return hashlib.md5(cmd).hexdigest()\n"
	if err := os.WriteFile(filepath.Join(h.ws, "app", "run.py"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	fixture := filepath.Join(t.TempDir(), "semgrep.json")
	if err := os.WriteFile(fixture, []byte(semgrepOut), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := strings.SplitN(h.env["PATH"], ":", 2)[0]
	script := `#!/bin/sh
[ "$1" = --version ] && { echo "1.100.0"; exit 0; }
while [ $# -gt 0 ]; do [ "$1" = "--output" ] && out="$2"; shift; done
cp "` + fixture + `" "$out"
`
	if err := os.WriteFile(filepath.Join(bin, "semgrep"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return h
}

// The platform says result 0 is a known false positive: the job keeps it in
// its SARIF marked suppressed (external, accepted, with the decision and the
// link, never a person), leaves it out of its merge request report and its
// counts, lists it in a collapsed "Hidden by decision" step summary section,
// keeps it in the CTIS record, and says how many it left out. Every SAST
// result goes up with the hash of its code and, read from the checked-out
// tree, the code and the lines around it (semgrep without a login gives only
// a placeholder).
func TestScanMarksKnownFalsePositivesSuppressed(t *testing.T) {
	h := setupSAST(t)
	summary := filepath.Join(t.TempDir(), "summary.md")
	if err := os.WriteFile(summary, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h.env["GITHUB_STEP_SUMMARY"] = summary
	h.p.known = `[{"index":0,"decision":"false_positive","finding_id":"f-1","url":"https://console.example/findings/f-1"}]`
	h.p.verdict = "pass"
	code, stdout, stderr := h.run("scan", "--capability", "sast",
		"--sarif", filepath.Join(h.out, "s.sarif"), "--gitlab-report", filepath.Join(h.out, "gl.json"),
		"--ctis", filepath.Join(h.out, "r.json"))
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "1 result(s) already decided on OpenCTEM are not counted here (1 false positive)") {
		t.Fatalf("no hidden count in the log:\n%s", stdout)
	}
	if !strings.Contains(stdout, "[sast] 1 finding(s)") {
		t.Fatalf("summary still counts the known result:\n%s", stdout)
	}
	if body := h.file("gl.json"); strings.Contains(body, "py.cmdi") || !strings.Contains(body, "py.md5") {
		t.Error("gl.json: the known false positive is shown or the open result is missing")
	}
	var log struct {
		Runs []struct {
			Results []struct {
				RuleID       string `json:"ruleId"`
				Suppressions []struct {
					Kind, Status, Justification string
				} `json:"suppressions"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(h.file("s.sarif")), &log); err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, r := range log.Runs[0].Results {
		got[r.RuleID] = len(r.Suppressions)
		if r.RuleID != "py.cmdi" {
			continue
		}
		sp := r.Suppressions[0]
		if sp.Kind != "external" || sp.Status != "accepted" ||
			sp.Justification != "Decided in OpenCTEM: Not a real issue https://console.example/findings/f-1" {
			t.Errorf("suppression: %+v", sp)
		}
	}
	if len(got) != 2 || got["py.cmdi"] != 1 || got["py.md5"] != 0 {
		t.Fatalf("SARIF must keep both results and mark only the decided one: %v", got)
	}
	sum, err := os.ReadFile(summary)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(sum); !strings.Contains(s, "<details><summary>Hidden by decision: 1 (not a real issue 1)</summary>") ||
		!strings.Contains(s, "| `py.cmdi` | `app/run.py:5` | [Not a real issue](https://console.example/findings/f-1) |") {
		t.Fatalf("step summary:\n%s", s)
	}
	if ctisFile := h.file("r.json"); !strings.Contains(ctisFile, "py.cmdi") {
		t.Error("the CTIS record dropped a result")
	}
	if len(h.p.uploads) != 1 {
		t.Fatalf("uploads: %d", len(h.p.uploads))
	}
	var up struct {
		Findings []struct {
			RuleID   string            `json:"rule_id"`
			Partial  map[string]string `json:"partial_fingerprints"`
			Location struct {
				Snippet          string `json:"snippet"`
				ContextSnippet   string `json:"context_snippet"`
				ContextStartLine int    `json:"context_start_line"`
			} `json:"location"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(h.p.uploads[0], &up); err != nil {
		t.Fatal(err)
	}
	if len(up.Findings) != 2 {
		t.Fatalf("the platform must receive every result, got %d", len(up.Findings))
	}
	for _, f := range up.Findings {
		if len(f.Partial["snippetHash/v1"]) != 32 {
			t.Errorf("%s: no code hash: %v", f.RuleID, f.Partial)
		}
		want := map[string]string{"py.cmdi": "    os.system(cmd)", "py.md5": "    return hashlib.md5(cmd).hexdigest()"}[f.RuleID]
		if f.Location.Snippet != want {
			t.Errorf("%s: snippet %q, want %q", f.RuleID, f.Location.Snippet, want)
		}
		// Five lines above the flagged one (line 5 and line 7), to the end of the file.
		if from := map[string]int{"py.cmdi": 1, "py.md5": 2}[f.RuleID]; f.Location.ContextStartLine != from || !strings.Contains(f.Location.ContextSnippet, "def run(cmd):") {
			t.Errorf("%s: context from %d: %q", f.RuleID, f.Location.ContextStartLine, f.Location.ContextSnippet)
		}
	}
}

// OPENCTEM_CODE_SNIPPETS=false: only the hash of the flagged lines leaves
// the job, never the code.
func TestScanCodeSnippetsOff(t *testing.T) {
	h := setupSAST(t)
	h.env[envCodeSnippets] = "false"
	h.p.verdict = "pass"
	code, stdout, stderr := h.run("scan", "--capability", "sast")
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	if len(h.p.uploads) != 1 {
		t.Fatalf("uploads: %d", len(h.p.uploads))
	}
	body := string(h.p.uploads[0])
	if strings.Contains(body, "os.system") || strings.Contains(body, "hashlib") || strings.Contains(body, "def run") {
		t.Fatalf("the source code was uploaded: %s", body)
	}
	if !strings.Contains(body, "snippetHash/v1") {
		t.Fatal("no code hash")
	}
}

// Without the platform nothing is hidden: the job cannot know.
func TestScanWithoutPlatformHidesNothing(t *testing.T) {
	h := setupSAST(t)
	h.env = map[string]string{"PATH": h.env["PATH"], "OPENCTEM_WORKSPACE": h.ws}
	code, stdout, stderr := h.run("scan", "--capability", "sast", "--sarif", filepath.Join(h.out, "s.sarif"))
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	if body := h.file("s.sarif"); !strings.Contains(body, "py.cmdi") || !strings.Contains(body, "py.md5") {
		t.Fatal("a standalone scan hid a result")
	}
}

// Known entries outside the report are ignored; nothing else is hidden.
func TestWithoutKnownIgnoresBadIndexes(t *testing.T) {
	h := setupSAST(t)
	h.p.known = `[{"index":7,"decision":"false_positive"},{"index":-1,"decision":"accepted"}]`
	h.p.verdict = "pass"
	if code, stdout, stderr := h.run("scan", "--capability", "sast", "--sarif", filepath.Join(h.out, "s.sarif")); code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	if body := h.file("s.sarif"); !strings.Contains(body, "py.cmdi") || !strings.Contains(body, "py.md5") {
		t.Fatal("an out-of-range index hid a result")
	}
}

// A secret goes up as the keyed hash of its raw value under the key the
// exchange handed the run; the raw value never does.
func TestScanSendsSecretsAsKeyedHashes(t *testing.T) {
	h := setup(t)
	h.p.verdict = "pass"
	if code, stdout, stderr := h.run("scan", "--capability", "secrets"); code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	if len(h.p.uploads) != 1 {
		t.Fatalf("uploads: %d", len(h.p.uploads))
	}
	up := string(h.p.uploads[0])
	if !strings.Contains(up, `"fingerprint":"ctis-fp/2:`) || strings.Contains(up, rawSecret) {
		t.Fatalf("upload: fingerprint present %v, raw secret present %v", strings.Contains(up, `"fingerprint":"ctis-fp/2:`), strings.Contains(up, rawSecret))
	}
}
