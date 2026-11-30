package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"
)

func TestCodeSnippets_Capabilities(t *testing.T) {
	env := func(v string) func(string) string {
		return func(k string) string {
			if k == envCodeSnippets {
				return v
			}
			return ""
		}
	}
	for _, c := range []struct {
		capability, value string
		want              bool
	}{
		{"sast", "", true}, {"iac", "", true}, {"sast", "true", true},
		{"sast", "false", false}, {"iac", "OFF", false}, {"sast", "0", false},
		{"secrets", "", false}, {"sca", "", false}, {"container", "", false},
	} {
		if got := codeSnippets(c.capability, env(c.value)); got != c.want {
			t.Errorf("codeSnippets(%q, %q) = %v", c.capability, c.value, got)
		}
	}
}

// The tree is read through an os.Root: a symbolic link out of it is not
// followed, a missing file is no error, and a known raw secret is masked.
func TestFillCode_StaysInTheTree(t *testing.T) {
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "host.txt"), []byte("one\ntwo\nthree\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	src := "a := 1\ncall(\"known-raw-secret-0123456789\")\nb := 2\n"
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "host.txt"), filepath.Join(root, "link.txt")); err != nil {
		t.Skip("no symlinks:", err)
	}
	loc := func(p string) ctis.Finding {
		return ctis.Finding{Type: ctis.FindingTypeWeakness, Title: "t", Location: &ctis.FindingLocation{Path: p, StartLine: 2, EndLine: 2}}
	}
	r := &ctis.Report{Findings: []ctis.Finding{loc("main.go"), loc("link.txt"), loc("../host.txt"), loc("gone.go")}}
	st, err := fillCode(r, root, []string{"known-raw-secret-0123456789"})
	if err != nil {
		t.Fatal(err)
	}
	if l := r.Findings[0].Location; l.ContextStartLine != 1 || l.Snippet == "" || l.ContextSnippet == "" {
		t.Fatalf("main.go not read: %+v", l)
	}
	for _, f := range r.Findings {
		if l := f.Location; (l.Snippet != "" && l.Path != "main.go") || containsRaw(l) {
			t.Fatalf("%s: %+v", l.Path, l)
		}
	}
	if st.Unreadable != 3 {
		t.Fatalf("stats %+v", st)
	}
}

func containsRaw(l *ctis.FindingLocation) bool {
	const raw = "known-raw-secret-0123456789"
	return l != nil && (strings.Contains(l.Snippet, raw) || strings.Contains(l.ContextSnippet, raw))
}
