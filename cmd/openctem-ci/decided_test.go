package main

import (
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/ci/internal/platform"
)

// The hidden section names the decision, the rule and the link only, and the
// code-controlled rule id and path cannot break out of the table or inject
// HTML or links.
func TestHiddenSectionEscapesScannedText(t *testing.T) {
	r := &ctis.Report{Findings: []ctis.Finding{
		{RuleID: "x|<img src=x onerror=1>`[a](javascript:1)", Location: &ctis.FindingLocation{Path: "a\nb|c.go", StartLine: 3}},
		{RuleID: "tests.fixture", Location: &ctis.FindingLocation{Path: "tests/fx.py"}},
	}}
	out := hiddenSection(r, []platform.Known{
		{Index: 0, Decision: "accepted"},
		{Index: 1, Decision: "suppressed", RuleName: "Test fixtures"},
		{Index: 9, Decision: "duplicate"},
	})
	for _, bad := range []string{"<img", "onerror=1>", "](javascript", "a\nb"} {
		if strings.Contains(out, bad) {
			t.Fatalf("unsafe text %q in:\n%s", bad, out)
		}
	}
	if !strings.Contains(out, "Hidden by decision: 2 (accepted risk 1, covered by a rule 1)") ||
		!strings.Contains(out, `Covered by the rule "Test fixtures"`) || !strings.Contains(out, "`tests/fx.py`") {
		t.Fatalf("section:\n%s", out)
	}
	if hiddenSection(r, []platform.Known{{Index: 5, Decision: "accepted"}}) != "" {
		t.Fatal("a section for indexes outside the report")
	}
}

func TestDecidedJustifications(t *testing.T) {
	r := &ctis.Report{Findings: make([]ctis.Finding, 2)}
	got := decidedJustifications(r, []platform.Known{
		{Index: 0, Decision: "duplicate"},
		{Index: 1, Decision: "suppressed", RuleName: "Generated code", URL: "https://console.example/f/2"},
		{Index: 2, Decision: "accepted"},
	})
	if len(got) != 2 || got[0] != "Decided in OpenCTEM: Duplicate" ||
		got[1] != `Decided in OpenCTEM: Covered by the rule "Generated code" https://console.example/f/2` {
		t.Fatalf("%v", got)
	}
}
