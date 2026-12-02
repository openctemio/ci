package main

// Results already decided on OpenCTEM (false positive, duplicate, accepted
// risk, covered by an approved rule). The job never drops them silently:
// SARIF keeps them marked suppressed, and the summary lists them in a
// collapsed "Hidden by decision" section. No text names a person: only the
// decision, the rule that covers the result and a link, as the platform
// gives them.

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/ci/internal/platform"
)

// maxHiddenRows bounds the decided results listed in the step summary.
const maxHiddenRows = 50

// decisionWords is a decision in plain words.
func decisionWords(k platform.Known) string {
	switch k.Decision {
	case "false_positive":
		return "Not a real issue"
	case "duplicate":
		return "Duplicate"
	case "accepted":
		return "Accepted risk"
	case "suppressed":
		if name := strings.TrimSpace(platform.Sanitize(k.RuleName)); name != "" {
			return fmt.Sprintf("Covered by the rule %q", name)
		}
		return "Covered by a rule"
	default:
		return "Decided"
	}
}

// decidedJustifications are the SARIF justifications of the decided results,
// by their index in report: "Decided in OpenCTEM: <decision>", and the link
// when the platform gives one.
func decidedJustifications(report *ctis.Report, known []platform.Known) map[int]string {
	if report == nil || len(known) == 0 {
		return nil
	}
	out := make(map[int]string, len(known))
	for _, k := range known {
		if k.Index < 0 || k.Index >= len(report.Findings) {
			continue
		}
		why := "Decided in OpenCTEM: " + decisionWords(k)
		if k.URL != "" {
			why += " " + k.URL
		}
		out[k.Index] = why
	}
	return out
}

// printHidden appends the collapsed "Hidden by decision" section to the
// step summary, when there is one and the platform named decided results.
func (s *scanJob) printHidden(report *ctis.Report, up *platform.UploadResult) {
	if up == nil || len(up.Known) == 0 {
		return
	}
	p := s.e.getenv("GITHUB_STEP_SUMMARY")
	if p == "" {
		return
	}
	f, err := os.OpenFile(filepath.Clean(p), os.O_APPEND|os.O_WRONLY, 0) // #nosec G304 -- the runner's summary file
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	_, _ = f.WriteString(hiddenSection(report, up.Known))
}

// hiddenSection renders the decided results as a collapsed Markdown
// section. Rule ids and paths come from the scanned code: they are cut and
// stripped of anything that could break out of a table cell or a code span.
func hiddenSection(report *ctis.Report, known []platform.Known) string {
	rows := make([]platform.Known, 0, len(known))
	for _, k := range known {
		if k.Index >= 0 && k.Index < len(report.Findings) {
			rows = append(rows, k)
		}
	}
	if len(rows) == 0 {
		return ""
	}
	sort.Slice(rows, func(a, b int) bool { return rows[a].Index < rows[b].Index })
	counts := map[string]int{}
	for _, k := range rows {
		counts[decisionWords(platform.Known{Decision: k.Decision})]++
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s %d", strings.ToLower(k), counts[k]))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "<details><summary>Hidden by decision: %d (%s)</summary>\n\n", len(rows), strings.Join(parts, ", "))
	b.WriteString("Already decided in OpenCTEM. They are kept in SARIF as dismissed and are not counted by the gate.\n\n")
	b.WriteString("| Result | Where | Decision |\n|---|---|---|\n")
	for i, k := range rows {
		if i == maxHiddenRows {
			fmt.Fprintf(&b, "| and %d more | | |\n", len(rows)-maxHiddenRows)
			break
		}
		fd := &report.Findings[k.Index]
		decision := cell(decisionWords(k))
		if k.URL != "" {
			decision = fmt.Sprintf("[%s](%s)", decision, k.URL)
		}
		fmt.Fprintf(&b, "| %s | %s | %s |\n", codeCell(nonEmpty(fd.RuleID, fd.Title)), codeCell(where(fd)), decision)
	}
	b.WriteString("\n</details>\n\n")
	return b.String()
}

func where(f *ctis.Finding) string {
	if f.Location == nil || f.Location.Path == "" {
		return ""
	}
	if f.Location.StartLine > 0 {
		return fmt.Sprintf("%s:%d", f.Location.Path, f.Location.StartLine)
	}
	return f.Location.Path
}

// cell makes text safe for a Markdown table cell: one line, no pipes, no
// HTML, at most 120 characters.
func cell(s string) string {
	s = platform.Sanitize(s)
	s = strings.NewReplacer("|", "/", "<", "", ">", "", "\r", " ", "\n", " ", "`", "'", "[", "(", "]", ")").Replace(s)
	return truncate(strings.TrimSpace(s), 120)
}

// codeCell is cell in a code span ("" stays empty).
func codeCell(s string) string {
	if s = cell(s); s == "" {
		return ""
	}
	return "`" + s + "`"
}
