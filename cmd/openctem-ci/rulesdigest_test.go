package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/openctemio/ctis/v2"
)

// fakeOpengrep puts a stand-in opengrep that finds nothing on PATH.
func fakeOpengrep(t *testing.T, h *harness) {
	t.Helper()
	bin := t.TempDir()
	script := "#!/bin/sh\n[ \"$1\" = --version ] && { echo 1.25.0; exit 0; }\n" +
		"while [ $# -gt 0 ]; do [ \"$1\" = --output ] && out=\"$2\"; shift; done\n" +
		"echo '{\"results\":[],\"errors\":[],\"paths\":{\"scanned\":[]}}' > \"$out\"\n"
	if err := os.WriteFile(filepath.Join(bin, "opengrep"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	h.env["PATH"] = bin + ":" + h.env["PATH"]
}

// rulesContent scans with the given rules and returns the report's tool
// content.
func rulesContent(t *testing.T, files map[string]string, links map[string]string, args ...string) []ctis.ToolContent {
	t.Helper()
	h := setup(t)
	fakeOpengrep(t, h)
	for name, body := range files {
		p := filepath.Join(h.ws, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, to := range links {
		if err := os.Symlink(to, filepath.Join(h.ws, name)); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(h.out, "r.json")
	_, stdout, stderr := h.run(append([]string{"scan", "--capability", "sast", "--no-push", "--ctis", out}, args...)...)
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("no report: %v\n%s\n%s", err, stdout, stderr)
	}
	var r ctis.Report
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	if r.Tool == nil {
		t.Fatal("no tool block")
	}
	return r.Tool.Content
}

func rulesDigestOf(t *testing.T, c []ctis.ToolContent) string {
	t.Helper()
	if len(c) != 1 || c[0].Name != "repository-rules" || c[0].Version != "" {
		t.Fatalf("content = %+v, want one repository-rules entry", c)
	}
	return c[0].SHA256
}

func TestScanNamesTheRulesItLoaded(t *testing.T) {
	rules := map[string]string{"rules/a.yml": "rules: [a]\n", "rules/sub/b.yaml": "rules: [b]\n"}
	first := rulesDigestOf(t, rulesContent(t, rules, nil, "--sast-rules", "rules"))
	if len(first) != 64 {
		t.Fatalf("digest %q", first)
	}
	// The same rules in another checkout: the same digest.
	if got := rulesDigestOf(t, rulesContent(t, rules, nil, "--sast-rules", "rules/")); got != first {
		t.Errorf("same rules, digest %s then %s", first, got)
	}
	for name, changed := range map[string]map[string]string{
		"bytes": {"rules/a.yml": "rules: [x]\n", "rules/sub/b.yaml": "rules: [b]\n"},
		"name":  {"rules/c.yml": "rules: [a]\n", "rules/sub/b.yaml": "rules: [b]\n"},
		"fewer": {"rules/a.yml": "rules: [a]\n"},
	} {
		if got := rulesDigestOf(t, rulesContent(t, changed, nil, "--sast-rules", "rules")); got == first || len(got) != 64 {
			t.Errorf("%s changed: digest %q", name, got)
		}
	}
	one := rulesDigestOf(t, rulesContent(t, rules, nil, "--sast-rules", "rules/a.yml"))
	if len(one) != 64 || one == first {
		t.Errorf("one file: digest %q", one)
	}
}

func TestScanSaysWhenTheRulesAreUnknown(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "x.yml")
	if err := os.WriteFile(outside, []byte("rules: [x]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Dir(outside)
	rules := map[string]string{"rules/a.yml": "rules: [a]\n"}
	type unknown struct {
		files, links map[string]string
		rules        string
	}
	cases := map[string]unknown{}
	cases["link to a file outside"] = unknown{rules, map[string]string{"rules/out.yml": outside}, "rules"}
	cases["link to a directory outside"] = unknown{rules, map[string]string{"rules/more": outDir}, "rules"}
	cases["the path leaves the checkout"] = unknown{nil, map[string]string{"linked": outDir}, "linked"}
	cases["broken link"] = unknown{rules, map[string]string{"rules/gone.yml": "nowhere"}, "rules"}
	cases["no rule files"] = unknown{map[string]string{"rules/README.md": "hi"}, nil, "rules"}
	cases["no such path"] = unknown{nil, nil, "missing-rules"}
	for name, tc := range cases {
		if got := rulesDigestOf(t, rulesContent(t, tc.files, tc.links, "--sast-rules", tc.rules)); got != "" {
			t.Errorf("%s: digest %q, want unknown", name, got)
		}
	}
}

// Rules that are not a path are reported as before: no content.
func TestScanWithoutARulesPathNamesNoContent(t *testing.T) {
	for _, args := range [][]string{nil, {"--sast-rules", "p/default"}, {"--sast-rules", "https://example.com/r.yml"}} {
		if got := rulesContent(t, nil, nil, args...); len(got) != 0 {
			t.Errorf("%v: content %+v", args, got)
		}
	}
}
