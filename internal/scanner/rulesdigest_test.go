package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Past the limits, and for anything that is not a plain file, the rules are
// unknown.
func TestRulesDigestLimits(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("big/a.yml", strings.Repeat("a", maxRuleBytes/2+1))
	write("big/b.yml", strings.Repeat("b", maxRuleBytes/2+1))
	if r := pathRules("big", dir); r == nil || r.SHA256 != "" {
		t.Errorf("too large: %+v", r)
	}
	for i := 0; i <= maxRuleFiles; i++ {
		write(filepath.Join("many", strings.Repeat("x", 1+i/200), string(rune('a'+i%26))+strings.Repeat("y", i%200)+".yml"), "")
	}
	if r := pathRules("many", dir); r == nil || r.SHA256 != "" {
		t.Errorf("too many files: %+v", r)
	}
	// A link inside the rules directory is read; the pack and a registry
	// pack are not a path.
	write("ok/real.yml", "rules: []\n")
	if err := os.Symlink("real.yml", filepath.Join(dir, "ok", "alias.yml")); err != nil {
		t.Fatal(err)
	}
	if r := pathRules("ok", dir); r == nil || len(r.SHA256) != 64 {
		t.Errorf("link inside: %+v", r)
	}
	for _, cfg := range []string{PackDir, "p/default", "r/go.lang", "auto", "https://example.com/r.yml"} {
		if r := pathRules(cfg, dir); r != nil {
			t.Errorf("%s: %+v, want not a path", cfg, r)
		}
	}
}
