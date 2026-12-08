package main

// Diff-aware SAST on pull and merge requests: semgrep reports only what the
// change adds compared with the merge base, so a pull request is judged on
// its own findings and the scan stays fast on large repositories. Default
// branch runs and schedules always scan in full, which keeps the platform's
// baseline complete.

import (
	"context"
	"os/exec"
	"strings"
	"time"

	"github.com/openctemio/ci/internal/ciinfo"
	"github.com/openctemio/ci/internal/scanner"
)

// gitRunner runs git with fixed arguments in a directory and returns its
// trimmed output (replaced in tests).
type gitRunner func(ctx context.Context, dir string, args ...string) (string, error)

func runGit(ctx context.Context, dir string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...) //nolint:gosec // fixed git subcommands; branch names are checked
	cmd.Env = gitEnv(dir)
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

// gitEnv is the environment of the diff git calls. The checkout usually
// belongs to another user than this process (a container, a GitLab docker
// executor that clones as root): git then refuses it as a dubious-ownership
// repository and every call fails, which silently turned diff-aware scans
// into full scans. Exactly this directory is trusted, for this command only.
func gitEnv(dir string) []string {
	return []string{"GIT_TERMINAL_PROMPT=0", "HOME=/nonexistent", "PATH=/usr/bin:/bin:/usr/local/bin",
		"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=safe.directory", "GIT_CONFIG_VALUE_0=" + dir}
}

// mergedResultBase is what a merged result adds to: the merge commit's
// first parent when its second parent is the source branch tip (the target,
// or the train before this merge request), else the merge base with the
// target branch tip GitLab names (a merge request whose result is the
// source branch itself).
func mergedResultBase(ctx context.Context, dir string, getenv func(string) string, git gitRunner) (string, string) {
	src := strings.ToLower(strings.TrimSpace(getenv("CI_MERGE_REQUEST_SOURCE_BRANCH_SHA")))
	if p2, err := git(ctx, dir, "rev-parse", "--verify", "--quiet", "HEAD^2"); err == nil && scanner.CommitID(src) && p2 == src {
		if p1, err := git(ctx, dir, "rev-parse", "--verify", "--quiet", "HEAD^1"); err == nil && scanner.CommitID(p1) {
			return p1, "diff-aware: findings new in the merged result compared with the target " + p1[:12]
		}
	}
	if tgt := strings.ToLower(strings.TrimSpace(getenv("CI_MERGE_REQUEST_TARGET_BRANCH_SHA"))); scanner.CommitID(tgt) {
		if sha, err := git(ctx, dir, "merge-base", "HEAD", tgt); err == nil && scanner.CommitID(sha) {
			return sha, "diff-aware: findings new since the merge base with the target " + sha[:12]
		}
	}
	return "", "full scan (merged results pipeline: the target branch commit is not in the clone; raise GIT_DEPTH)"
}

// safeBranch reports whether a branch name can be passed to git as a ref.
func safeBranch(b string) bool {
	return b != "" && len(b) <= 255 && !strings.HasPrefix(b, "-") && !strings.Contains(b, "..") &&
		!strings.ContainsFunc(b, func(r rune) bool { return r <= ' ' || r == 0x7f || strings.ContainsRune(`~^:?*[\`, r) })
}

// baselineCommit returns the commit a diff-aware sast scan compares with,
// and a line saying what the scan does. "" means a full scan.
func baselineCommit(ctx context.Context, mode string, info ciinfo.Info, getenv func(string) string, git gitRunner) (string, string) {
	if mode == "off" {
		return "", "full scan (--diff off)"
	}
	if info.PullRequest == "" {
		if info.Tag != "" {
			// A tag has no merge request to compare with: it is scanned in
			// full, and OpenCTEM judges what is new against the default
			// branch (a tag run never resolves or baselines anything).
			return "", "full scan (tag pipeline: OpenCTEM judges new findings against the default branch)"
		}
		return "", "full scan (not a pull or merge request)"
	}
	if info.Fork {
		return "", "full scan (fork)"
	}
	dir := info.Workspace
	// A GitLab merged results or merge train pipeline checks out the merge
	// of the source branch into the target (or the train), not the source
	// branch: compared with the diff base, everything the target gained
	// since the branch forked would count as new in this merge request.
	switch strings.TrimSpace(getenv("CI_MERGE_REQUEST_EVENT_TYPE")) {
	case "merged_result", "merge_train":
		return mergedResultBase(ctx, dir, getenv, git)
	}
	// GitLab names the merge base itself.
	if sha := strings.ToLower(strings.TrimSpace(getenv("CI_MERGE_REQUEST_DIFF_BASE_SHA"))); scanner.CommitID(sha) {
		if _, err := git(ctx, dir, "cat-file", "-e", sha+"^{commit}"); err == nil {
			return sha, "diff-aware: findings new since the merge base " + sha[:12]
		}
		return "", "full scan (the merge base is not in the clone: fetch more history)"
	}
	target := info.TargetBranch
	if !safeBranch(target) {
		return "", "full scan (no target branch)"
	}
	for _, ref := range []string{"refs/remotes/origin/" + target, "origin/" + target, target} {
		if sha, err := git(ctx, dir, "merge-base", "HEAD", ref); err == nil && scanner.CommitID(sha) {
			return sha, "diff-aware: findings new since the merge base with " + target + " (" + sha[:12] + ")"
		}
	}
	return "", "full scan (no merge base with " + target + ": check out with full history, e.g. fetch-depth: 0)"
}
