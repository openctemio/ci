package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// historyHarness is the job harness with a git repository of one commit as
// the workspace and a betterleaks stand-in that records its arguments.
func historyHarness(t *testing.T) (*harness, string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	h := setup(t)
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"-c", "user.email=a@b.c", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "x"}} {
		c := exec.Command("git", append([]string{"-C", h.ws}, args...)...)
		c.Env = gitEnv(h.ws)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	fixture, err := filepath.Abs("testdata/betterleaks.json")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	argsFile := filepath.Join(t.TempDir(), "args")
	script := "#!/bin/sh\n[ \"$1\" = version ] && { echo 'betterleaks version 1.9.0'; exit 0; }\n" +
		"case \"$*\" in */check.json*) for a in \"$@\"; do case \"$a\" in */check.json) echo '[{\"RuleID\":\"github-pat\",\"File\":\"sub/app.yaml\"}]' > \"$a\";; esac; done; exit 0;; esac\n" +
		"echo \"$@\" > " + argsFile +
		"\nwhile [ $# -gt 0 ]; do [ \"$1\" = \"--report-path\" ] && out=\"$2\"; shift; done\ncp \"" + fixture + "\" \"$out\"\n"
	if err := os.WriteFile(filepath.Join(bin, "betterleaks"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	h.env["PATH"] = bin + ":" + h.env["PATH"]
	return h, argsFile
}

func readArgs(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// --secrets-history all on a pushed branch (a scheduled pipeline) scans every
// commit in git mode; the default scans the checked-out files.
func TestSecretsHistoryAll(t *testing.T) {
	for name, c := range map[string]struct {
		args []string
		env  string
		mode string
	}{
		"default":  {nil, "", "dir "},
		"flag":     {[]string{"--secrets-history", "all"}, "", "git "},
		"variable": {nil, "all", "git "},
	} {
		t.Run(name, func(t *testing.T) {
			h, argsFile := historyHarness(t)
			if c.env != "" {
				h.env["OPENCTEM_SECRETS_HISTORY"] = c.env
			}
			code, stdout, stderr := h.run(append([]string{"scan", "--capability", "secrets", "--no-push"}, c.args...)...)
			if code != 0 {
				t.Fatalf("exit %d: %s", code, stderr)
			}
			got := readArgs(t, argsFile)
			if !strings.HasPrefix(got, c.mode) || strings.Contains(got, "..HEAD") {
				t.Fatalf("betterleaks %s", got)
			}
			if c.mode == "git " && !strings.Contains(stdout, "every commit of the history (1 commits") {
				t.Fatalf("the log does not say what was scanned: %s", stdout)
			}
		})
	}
}

// On a merge request the change's commits are scanned, never the whole
// history; a subdirectory target and an unknown value are errors.
func TestSecretsHistoryAllLimits(t *testing.T) {
	h, argsFile := historyHarness(t)
	h.env["CI_MERGE_REQUEST_IID"], h.env["CI_MERGE_REQUEST_TARGET_BRANCH_NAME"] = "4", "main"
	h.env["CI_MERGE_REQUEST_DIFF_BASE_SHA"] = strings.Repeat("0", 40) // not in the clone: falls back to the files
	code, stdout, stderr := h.run("scan", "--capability", "secrets", "--no-push", "--secrets-history", "all")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if got := readArgs(t, argsFile); !strings.HasPrefix(got, "dir ") || !strings.Contains(stdout, "not used on a pull or merge request") {
		t.Fatalf("merge request scanned %q: %s", got, stdout)
	}

	h, _ = historyHarness(t)
	if code, _, stderr := h.run("scan", "--capability", "secrets", "--no-push", "--secrets-history", "all", "--target", "app"); code != 2 ||
		!strings.Contains(stderr, "scans the whole repository") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if code, _, stderr := h.run("scan", "--capability", "secrets", "--secrets-history", "everything"); code != 2 ||
		!strings.Contains(stderr, "must be change or all") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

// A shallow clone is scanned with a warning that names the fix.
func TestSecretsHistoryShallowWarns(t *testing.T) {
	h, _ := historyHarness(t)
	shallow := filepath.Join(h.ws, ".git", "shallow")
	head, err := runGit(t.Context(), h.ws, "rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(shallow, []byte(head+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := h.run("scan", "--capability", "secrets", "--no-push", "--secrets-history", "all")
	if code != 0 || !strings.Contains(stderr, "the clone is shallow") || !strings.Contains(stderr, "fetch-depth: 0") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}
