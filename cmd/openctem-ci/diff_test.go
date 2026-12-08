package main

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/ci/internal/ciinfo"
)

func fakeGit(answers map[string]string) gitRunner {
	return func(_ context.Context, _ string, args ...string) (string, error) {
		if out, ok := answers[strings.Join(args, " ")]; ok {
			return out, nil
		}
		return "", errors.New("unknown")
	}
}

func TestBaselineCommit(t *testing.T) {
	ctx := context.Background()
	base := strings.Repeat("a", 40)
	pr := ciinfo.Info{PullRequest: "7", TargetBranch: "main", Workspace: "/w"}
	none := func(string) string { return "" }

	if sha, note := baselineCommit(ctx, "auto", pr, none, fakeGit(map[string]string{"merge-base HEAD refs/remotes/origin/main": base})); sha != base || !strings.Contains(note, "diff-aware") {
		t.Fatalf("merge base: %q %q", sha, note)
	}
	// No history: a full scan that says how to fix it.
	if sha, note := baselineCommit(ctx, "auto", pr, none, fakeGit(nil)); sha != "" || !strings.Contains(note, "fetch-depth") {
		t.Fatalf("no history: %q %q", sha, note)
	}
	// GitLab gives the merge base; it must be in the clone.
	gl := func(k string) string {
		if k == "CI_MERGE_REQUEST_DIFF_BASE_SHA" {
			return base
		}
		return ""
	}
	if sha, _ := baselineCommit(ctx, "auto", pr, gl, fakeGit(map[string]string{"cat-file -e " + base + "^{commit}": ""})); sha != base {
		t.Fatalf("gitlab merge base: %q", sha)
	}
	if sha, _ := baselineCommit(ctx, "auto", pr, gl, fakeGit(nil)); sha != "" {
		t.Fatalf("gitlab merge base missing from the clone: %q", sha)
	}
	// A tag pipeline is scanned in full, and the log says how it is judged.
	if sha, note := baselineCommit(ctx, "auto", ciinfo.Info{Tag: "v1.2.0", Workspace: "/w"}, none, fakeGit(nil)); sha != "" ||
		!strings.Contains(note, "tag pipeline") || !strings.Contains(note, "default branch") {
		t.Fatalf("tag: %q %q", sha, note)
	}
	// Full scans: off, not a pull request, a fork, a hostile target branch.
	for name, c := range map[string]struct {
		mode string
		info ciinfo.Info
	}{
		"off":              {"off", pr},
		"push":             {"auto", ciinfo.Info{TargetBranch: "main"}},
		"fork":             {"auto", ciinfo.Info{PullRequest: "7", TargetBranch: "main", Fork: true}},
		"option injection": {"auto", ciinfo.Info{PullRequest: "7", TargetBranch: "--upload-pack=x"}},
		"range":            {"auto", ciinfo.Info{PullRequest: "7", TargetBranch: "main..evil"}},
	} {
		if sha, _ := baselineCommit(ctx, c.mode, c.info, none, fakeGit(map[string]string{"merge-base HEAD refs/remotes/origin/main": base})); sha != "" {
			t.Fatalf("%s: diff-aware with %q", name, sha)
		}
	}
	// A git answer that is not a commit id is not used.
	if sha, _ := baselineCommit(ctx, "auto", pr, none, fakeGit(map[string]string{"merge-base HEAD refs/remotes/origin/main": "--evil"})); sha != "" {
		t.Fatalf("non-commit answer used: %q", sha)
	}
}

// The diff git calls trust exactly the checkout: a checkout owned by another
// user (GitLab's docker executor clones as root) is otherwise refused as a
// dubious-ownership repository and the scan silently falls back to full.
func TestGitEnvTrustsTheCheckoutOnly(t *testing.T) {
	env := strings.Join(gitEnv("/builds/acme/api"), "\n")
	for _, want := range []string{"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=safe.directory", "GIT_CONFIG_VALUE_0=/builds/acme/api", "GIT_TERMINAL_PROMPT=0"} {
		if !strings.Contains(env, want) {
			t.Errorf("missing %s in\n%s", want, env)
		}
	}
	if strings.Contains(env, "=*") {
		t.Errorf("every directory trusted:\n%s", env)
	}
}

// End to end with a real repository owned by this user: the merge base is
// found through gitEnv (a smoke test that the environment does not break git).
func TestRunGitWithTrustedCheckout(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"-c", "user.email=a@b.c", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "x"}} {
		c := exec.Command("git", append([]string{"-C", dir}, args...)...)
		c.Env = gitEnv(dir)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	if out, err := runGit(context.Background(), dir, "rev-parse", "HEAD"); err != nil || len(out) != 40 {
		t.Fatalf("rev-parse: %q %v", out, err)
	}
}

// A scan against a merge base is incremental, whatever coverage the report
// had (a default-branch report would otherwise be full); without a baseline
// the coverage stays.
func TestMarkIncremental(t *testing.T) {
	base := strings.Repeat("a", 40)
	for name, c := range map[string]struct {
		before   ctis.CoverageType
		baseline string
		want     ctis.CoverageType
	}{
		"pull request":           {ctis.CoveragePartial, base, ctis.CoverageIncremental},
		"never full with a base": {ctis.CoverageFull, base, ctis.CoverageIncremental},
		"no base":                {ctis.CoverageFull, "", ctis.CoverageFull},
		"not a commit id":        {ctis.CoveragePartial, "main", ctis.CoveragePartial},
	} {
		r := &ctis.Report{Metadata: ctis.ReportMetadata{CoverageType: c.before}}
		markIncremental(r, c.baseline)
		if r.Metadata.CoverageType != c.want {
			t.Errorf("%s: %q, want %q", name, r.Metadata.CoverageType, c.want)
		}
	}
	markIncremental(nil, base)
}

// A GitLab merged results (or merge train) pipeline compares with what the
// merge commit merges into, never with the diff base: what the target gained
// since the branch forked is not new in the merge request.
func TestBaselineCommitMergedResult(t *testing.T) {
	ctx := context.Background()
	diffBase, target, source := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)
	pr := ciinfo.Info{PullRequest: "7", TargetBranch: "main", Workspace: "/w"}
	env := func(event string) func(string) string {
		return func(k string) string {
			return map[string]string{"CI_MERGE_REQUEST_DIFF_BASE_SHA": diffBase, "CI_MERGE_REQUEST_EVENT_TYPE": event,
				"CI_MERGE_REQUEST_TARGET_BRANCH_SHA": target, "CI_MERGE_REQUEST_SOURCE_BRANCH_SHA": source}[k]
		}
	}
	merge := fakeGit(map[string]string{"rev-parse --verify --quiet HEAD^2": source, "rev-parse --verify --quiet HEAD^1": target,
		"cat-file -e " + diffBase + "^{commit}": ""})
	for _, ev := range []string{"merged_result", "merge_train"} {
		if sha, note := baselineCommit(ctx, "auto", pr, env(ev), merge); sha != target || !strings.Contains(note, "merged result") {
			t.Fatalf("%s: %q %q, want the merge commit's first parent", ev, sha, note)
		}
	}
	// The result is not a merge of the source tip (fast-forward): the merge
	// base with the target tip.
	ff := fakeGit(map[string]string{"merge-base HEAD " + target: diffBase})
	if sha, _ := baselineCommit(ctx, "auto", pr, env("merged_result"), ff); sha != diffBase {
		t.Fatalf("fast-forward result: %q", sha)
	}
	// Nothing in the clone: a full scan that says why, never the diff base.
	if sha, note := baselineCommit(ctx, "auto", pr, env("merged_result"), fakeGit(map[string]string{"cat-file -e " + diffBase + "^{commit}": ""})); sha != "" || !strings.Contains(note, "GIT_DEPTH") {
		t.Fatalf("no target in the clone: %q %q", sha, note)
	}
	// A detached merge request pipeline keeps the diff base.
	if sha, _ := baselineCommit(ctx, "auto", pr, env("detached"), merge); sha != diffBase {
		t.Fatalf("detached: %q", sha)
	}
}

// End to end on a real repository: the merged result's findings baseline is
// the target tip, so a commit the target gained after the fork is not in the
// range a secrets scan reads.
func TestMergedResultBaseRealGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	g := func(args ...string) string {
		t.Helper()
		out, err := runGit(context.Background(), dir, append([]string{"-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return out
	}
	g("init", "-q", "-b", "main")
	g("commit", "-q", "--allow-empty", "-m", "base")
	base := g("rev-parse", "HEAD")
	g("checkout", "-q", "-b", "feature")
	g("commit", "-q", "--allow-empty", "-m", "feature")
	src := g("rev-parse", "HEAD")
	g("checkout", "-q", "main")
	g("commit", "-q", "--allow-empty", "-m", "main after the fork")
	tgt := g("rev-parse", "HEAD")
	g("checkout", "-q", "--detach", "main")
	g("merge", "-q", "--no-ff", "-m", "merge", "feature")
	getenv := func(k string) string {
		return map[string]string{"CI_MERGE_REQUEST_EVENT_TYPE": "merged_result", "CI_MERGE_REQUEST_SOURCE_BRANCH_SHA": src,
			"CI_MERGE_REQUEST_TARGET_BRANCH_SHA": tgt, "CI_MERGE_REQUEST_DIFF_BASE_SHA": base}[k]
	}
	sha, note := baselineCommit(context.Background(), "auto", ciinfo.Info{PullRequest: "1", TargetBranch: "main", Workspace: dir}, getenv, runGit)
	if sha != tgt {
		t.Fatalf("baseline %q (%s), want the target tip %q", sha, note, tgt)
	}
}
