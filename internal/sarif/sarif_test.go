package sarif

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"
)

func TestFromReports(t *testing.T) {
	cvss := 9.1
	r := &ctis.Report{Tool: &ctis.Tool{Name: "semgrep", Version: "1.100.0"}, Findings: []ctis.Finding{
		{RuleID: "r1", Title: "Command injection", Severity: "critical", Fingerprint: "fp1",
			Location:      &ctis.FindingLocation{Path: "a.py", StartLine: 3, EndLine: 2, StartColumn: 5, EndColumn: 9, Snippet: "secret-ish code"},
			Vulnerability: &ctis.VulnerabilityDetails{CWEIDs: []string{"CWE-78"}},
			Scores:        []ctis.Score{{System: ctis.ScoreSystemCVSS, Version: "3.1", Value: &cvss}}},
		{RuleID: "r1", Title: "Command injection", Severity: "critical", Location: &ctis.FindingLocation{Path: "b.py"}},
		{RuleID: "r2", Title: "No file", Severity: "low"},
		{Title: "Only a title", Severity: "medium", Location: &ctis.FindingLocation{Path: "c.py", StartLine: 1}},
	}}
	log, st := FromReports([]*ctis.Report{r, nil}, Options{Category: "sast"})
	if st.Written != 3 || st.NoLocation != 1 || len(log.Runs) != 1 {
		t.Fatalf("%+v %d runs", st, len(log.Runs))
	}
	run := log.Runs[0]
	if run.AutomationDetails.ID != "openctem/sast/" || run.Tool.Driver.Name != "semgrep" || len(run.Tool.Driver.Rules) != 2 {
		t.Fatalf("%+v", run)
	}
	res := run.Results[0]
	if res.Level != "error" || res.PartialFingerprints[FingerprintKey] != "fp1" || res.Locations[0].PhysicalLocation.Region.EndLine != 0 {
		t.Fatalf("%+v", res)
	}
	if run.Results[1].RuleIndex != 0 || run.Results[2].RuleID != "Only a title" || run.Results[2].RuleIndex != 1 {
		t.Fatalf("rule index: %+v", run.Results)
	}
	rule := run.Tool.Driver.Rules[0]
	if rule.Properties.SecuritySeverity != "9.1" || !strings.Contains(strings.Join(rule.Properties.Tags, ","), "external/cwe/cwe-78") {
		t.Fatalf("%+v", rule.Properties)
	}
	data, err := log.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "secret-ish code") {
		t.Fatal("a snippet was copied into SARIF")
	}
	var back map[string]any
	if err := json.Unmarshal(data, &back); err != nil || back["version"] != "2.1.0" {
		t.Fatalf("%v %v", err, back["version"])
	}
}

func TestEmptyLogHasRuns(t *testing.T) {
	log, _ := FromReports(nil, Options{})
	data, _ := log.Marshal()
	if !strings.Contains(string(data), `"runs": []`) {
		t.Fatalf("%s", data)
	}
	for sev, want := range map[ctis.Severity]string{"high": "error", "medium": "warning", "info": "note", "x": "note"} {
		if Level(sev) != want {
			t.Errorf("Level(%s) = %s", sev, Level(sev))
		}
	}
}

// The rule text is written once in the report's rules[] and the finding
// names it by rule_ref: SARIF reads the description and help from there, not
// from the occurrence's own title.
func TestRuleTextComesFromRules(t *testing.T) {
	r := &ctis.Report{
		Tool: &ctis.Tool{Name: "opengrep"},
		Rules: []ctis.Rule{{ID: "rule-1", RuleID: "py.cmdi", Name: "Subprocess injection",
			ShortDescription: "Untrusted input reaches a shell", FullDescription: "Long form", Help: "Pass an argument list"}},
		Findings: []ctis.Finding{{RuleID: "py.cmdi", RuleRef: "rule-1", Title: "py.cmdi at a.py:3", Severity: "high",
			Location: &ctis.FindingLocation{Path: "a.py", StartLine: 3}}},
	}
	log, _ := FromReports([]*ctis.Report{r}, Options{})
	rule := log.Runs[0].Tool.Driver.Rules[0]
	if rule.ID != "py.cmdi" || rule.Name != "Subprocess injection" || rule.ShortDescription.Text != "Untrusted input reaches a shell" ||
		rule.FullDescription == nil || rule.FullDescription.Text != "Long form" || rule.Help == nil || rule.Help.Text != "Pass an argument list" {
		t.Fatalf("%+v", rule)
	}
}

// A decided result stays in the log, marked suppressed (external,
// accepted); with several reports the marks are ignored (they name indexes
// of one report).
func TestDecidedResultsAreSuppressedNotDropped(t *testing.T) {
	r := &ctis.Report{Tool: &ctis.Tool{Name: "semgrep"}, Findings: []ctis.Finding{
		{RuleID: "a", Severity: ctis.SeverityHigh, Location: &ctis.FindingLocation{Path: "a.go", StartLine: 1}},
		{RuleID: "b", Severity: ctis.SeverityHigh, Location: &ctis.FindingLocation{Path: "b.go", StartLine: 2}},
	}}
	log, st := FromReports([]*ctis.Report{r}, Options{Decided: map[int]string{1: "Decided in OpenCTEM: Duplicate"}})
	res := log.Runs[0].Results
	if len(res) != 2 || st.Suppressed != 1 || len(res[0].Suppressions) != 0 ||
		len(res[1].Suppressions) != 1 || res[1].Suppressions[0] != (Suppression{Kind: "external", Status: "accepted", Justification: "Decided in OpenCTEM: Duplicate"}) {
		t.Fatalf("results %+v stats %+v", res, st)
	}
	log, st = FromReports([]*ctis.Report{r, r}, Options{Decided: map[int]string{1: "x"}})
	if st.Suppressed != 0 || len(log.Runs[1].Results[1].Suppressions) != 0 {
		t.Fatal("marks applied across several reports")
	}
}
