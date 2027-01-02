// Package scanner runs the tool of a capability and returns its native
// output. Each tool runs with a fixed argument list (no shell), a timeout,
// a filtered environment and its output in a private temporary directory
// that is removed afterwards: the raw output of a secret scanner holds the
// secrets themselves and must never land in the workspace, where a CI job
// could publish it as an artifact.
package scanner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/ctis/v2/importer"

	"github.com/openctemio/ci/internal/capability"
)

// maxOutput bounds the native output read back (the importer caps it again).
const maxOutput = 512 << 20

// maxStderr bounds the tool's error output kept for the log.
const maxStderr = 16 << 10

// Options configure a scan.
type Options struct {
	// Target is the directory to scan (repository capabilities).
	Target string
	// Root is the repository root (the workspace) when Target is a
	// directory inside it; git (semgrep's file list, the baseline commit)
	// works on the root, so the root is trusted as well.
	Root string
	// Image is the image reference to scan (the container capability).
	Image string
	// SASTRules replaces the default sast rules (a registry pack such as
	// p/default, fetched by the engine on this runner, or a path in the
	// repository).
	SASTRules string
	// BaselineCommit is a pull request's merge base: sast reports only
	// findings that are not already in that commit (semgrep
	// --baseline-commit), secrets scans only the commits after it
	// (betterleaks git --log-opts=<base>..HEAD). Anything but a commit id
	// is ignored and the scan is full.
	BaselineCommit string
	// AllHistory: secrets scans every commit reachable from HEAD (betterleaks
	// git, no range) instead of the checked-out files. A BaselineCommit
	// takes precedence: a pull request scans only its own commits.
	AllHistory bool
	// Timeout of the tool (default 30 minutes).
	Timeout time.Duration
	// Getenv reads the environment passed on (filtered) to the tool.
	Getenv func(string) string
	// Environ lists the environment (os.Environ by default).
	Environ func() []string
	// Stderr receives the tool's progress output.
	Stderr io.Writer
}

// Result is a tool's native output.
type Result struct {
	Tool    string
	Version string
	// Output is the tool's native report.
	Output []byte
	// Format tells the importer how to read Output.
	Format importer.Format
	// Duration of the tool run.
	Duration time.Duration
	// UnusedConfig lists the scanner configuration and ignore files found in
	// the scanned tree. They were not used.
	UnusedConfig []string
	// Rules describes sast rules read from a path, nil otherwise.
	Rules *PathRules
	// Partial: the tool failed (Run also returns its error), but it had
	// written a report. The results in it are what the tool found before it
	// failed, never a complete scan.
	Partial bool
}

// ErrTimeout: the tool did not finish within its time limit.
var ErrTimeout = errors.New("the tool did not finish in time")

// PackDir is where the ci-opengrep image installs the OpenCTEM rules pack
// (github.com/openctemio/sast-rules, a signed release verified at build).
// The rules "openctem" name it.
var PackDir = "/opt/openctem/sast-rules/rules"

// PackRules names the OpenCTEM rules pack as sast rules.
const PackRules = "openctem"

// DefaultSASTRules is the registry pack used when no sast rules are set and
// the image has no rules pack (the ci-semgrep image).
// The engine fetches it on the CI runner at scan time; the image does not
// redistribute registry rules.
const DefaultSASTRules = "p/default"

// SASTEngines are the sast engines, in order of preference: an image runs
// the first one it has (ci-opengrep: opengrep; ci-semgrep: semgrep).
var SASTEngines = []string{"opengrep", "semgrep"}

// Resolve returns the capability with the tool this environment runs: for
// sast, the first engine of SASTEngines on PATH (the catalog's when none
// is, so the error names it).
func Resolve(c capability.Capability, environ func() []string) capability.Capability {
	if c.Name != "sast" {
		return c
	}
	if environ == nil {
		environ = os.Environ
	}
	env := allowedEnv(environ(), "", false, "")
	for _, t := range SASTEngines {
		if _, err := lookPath(t, env); err == nil {
			c.Tool = t
			return c
		}
	}
	return c
}

// Run runs the capability's tool.
func Run(ctx context.Context, c capability.Capability, opts Options) (*Result, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 30 * time.Minute
	}
	if opts.Stderr == nil {
		opts.Stderr = io.Discard
	}
	if opts.Environ == nil {
		opts.Environ = os.Environ
	}
	dir, err := os.MkdirTemp("", "openctem-ci-")
	if err != nil {
		return nil, fmt.Errorf("create a private output directory: %w (openctem-ci needs a writable temporary "+
			"directory outside the checkout: on a read-only root file system set TMPDIR to a writable volume, "+
			"for example an emptyDir mounted at /tmp)", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- a directory: 0700 is owner-only
		return nil, err
	}

	c = Resolve(c, opts.Environ)
	if c.Target == capability.TargetRepository {
		if opts.Target == "" {
			opts.Target = "."
		}
		if opts.Target, err = filepath.Abs(opts.Target); err != nil {
			return nil, err
		}
	}
	runDir := opts.Target
	if runDir == "" {
		runDir, _ = os.Getwd()
	}
	ws, err := newWorkspace(dir, opts.Target)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	environ := opts.Environ()
	image := ""
	if c.Target == capability.TargetImage {
		image = strings.TrimSpace(opts.Image)
	}
	env := allowedEnv(environ, c.Tool, image != "", runDir)
	var extraEnv []string
	if c.Tool == "trivy" {
		login, err := registryLogin(environ, image, dir)
		if err != nil {
			return nil, err
		}
		extraEnv = append(extraEnv, login...)
		if image == "" {
			home, err := fileScanHome(environ, env, runDir, dir)
			if err != nil {
				return nil, err
			}
			extraEnv = append(extraEnv, home...)
		}
		if err := checkTrivyCache(env, runDir, opts.Target, opts.Root); err != nil {
			return nil, err
		}
		// A runner that starts the image as another user (OpenShift, a
		// Kubernetes runAsUser, a read-only root file system) cannot write
		// the image's cache directory: trivy would fail to store its
		// database. Use a fresh private directory of this run instead.
		// A read-only cache that already holds a database (an air-gapped
		// runner's mounted volume) is kept: trivy reads it as before.
		if cache := trivyCacheDir(env, runDir); cache != "" && !writableDir(cache) && !hasTrivyDB(cache) {
			private := filepath.Join(dir, "trivy-cache")
			extraEnv = append(extraEnv, "TRIVY_CACHE_DIR="+private)
			_, _ = fmt.Fprintf(opts.Stderr, "[trivy] the cache directory %s is not writable by this user (uid %d): "+
				"the database is downloaded into a private directory for this job; set TRIVY_CACHE_DIR to a writable "+
				"volume outside the checkout to keep it between jobs\n", cache, os.Getuid())
		}
	}
	if c.Tool == "betterleaks" && (opts.AllHistory || CommitID(opts.BaselineCommit)) {
		if ws.history, err = newHistory(ctx, env, gitDir(opts.Target, opts.Root), dir); err != nil {
			return nil, err
		}
		extraEnv = append(extraEnv, ws.history.env...)
	}
	argv, format, err := Command(c, opts, ws)
	out := ws.out
	if err != nil {
		return nil, err
	}
	if names := notPassed(environ, c.Tool); len(names) > 0 {
		_, _ = fmt.Fprintf(opts.Stderr, "[%s] these variables are not passed to the scanner: %s\n", c.Tool, strings.Join(names, ", "))
	}
	bin, err := lookPath(argv[0], env)
	if err != nil {
		return nil, err
	}
	unused := unusedConfig(c.Tool, env, opts.Target, opts.Root)
	version := Version(ctx, c.Tool, opts.Environ)
	var rules *PathRules
	if c.Name == "sast" {
		// Read before the engine runs: what it is about to load.
		if cfg, err := sastRules(opts.SASTRules); err == nil {
			rules = pathRules(cfg, opts.Target)
		}
	}
	start := time.Now()
	cmd := exec.CommandContext(ctx, bin, argv[1:]...) // #nosec G204 -- fixed argv from Command, no shell
	cmd.Env = env
	cmd.Env = append(cmd.Env, toolEnv(c.Tool, dir, opts.Target, opts.Root)...)
	cmd.Env = append(cmd.Env, defaultConfigEnv(c.Tool, env)...)
	checkEnv := slices.Clone(cmd.Env)
	cmd.Env = append(cmd.Env, extraEnv...)
	cmd.Dir = ws.cwd
	if c.Name == "sast" {
		// The engines report paths relative to the directory they run in,
		// and read the file list and the baseline from its git repository.
		cmd.Dir = opts.Target
	}
	if c.Tool == "betterleaks" {
		if err := ws.selfCheck(ctx, bin, checkEnv, argv[1] == "git"); err != nil {
			return nil, err
		}
	}
	stderr := &tailWriter{n: maxStderr}
	cmd.Stdout = io.Discard
	cmd.Stderr = stderr
	runErr := cmd.Run()
	dur := time.Since(start)
	// A failed tool may still have written a report: it is returned marked
	// partial, with the error, and the caller decides what to do with it.
	partial := func() *Result {
		data, err := readBounded(out)
		if err != nil || len(bytes.TrimSpace(data)) == 0 {
			return nil
		}
		return &Result{Tool: c.Tool, Version: version, Output: ws.relative(c.Tool, opts.Target, data), Format: format, Duration: dur, Partial: true, UnusedConfig: unused, Rules: rules}
	}
	if ctx.Err() == context.DeadlineExceeded {
		return partial(), fmt.Errorf("%w: %s did not finish within %s (raise --timeout, or scan a part with --target)",
			ErrTimeout, c.Tool, opts.Timeout)
	}
	if runErr != nil && !acceptedExit(c.Tool, runErr) {
		return partial(), fmt.Errorf("%s failed: %w: %s%s", c.Tool, runErr, lastLines(stderr.String(), 8), Hint(c.Tool, stderr.String()))
	}
	data, err := readBounded(out)
	if err != nil {
		return nil, fmt.Errorf("%s wrote no report: %w: %s%s", c.Tool, err, lastLines(stderr.String(), 8), Hint(c.Tool, stderr.String()))
	}
	return &Result{Tool: c.Tool, Version: version, Output: ws.relative(c.Tool, opts.Target, data), Format: format, Duration: dur, UnusedConfig: unused, Rules: rules}, nil
}

// DefaultSASTExcludes are the paths a SAST scan skips: dependencies, build
// output and tests, the list an absent ignore file would apply.
var DefaultSASTExcludes = []string{"node_modules", "build", "dist", "vendor", ".env", ".venv", ".tox",
	"*.min.js", ".npm", ".yarn", "test", "tests", "*_test.go"}

// Command returns the argument list of a capability's tool, writing its
// report to the run's workspace, and the importer format of that report.
func Command(c capability.Capability, opts Options, ws *workspace) ([]string, importer.Format, error) {
	out := ws.out
	// Files of the scanned tree never configure trivy: it gets our own empty
	// configuration, ignore file and secret rules (isolation.go).
	trivy := func(mode string, args ...string) []string {
		argv := append([]string{"trivy", mode}, args...)
		argv = append(argv, "--format", "json", "--output", out, "--exit-code", "0", "--quiet",
			"--config", ws.config, "--ignorefile", filepath.Join(ws.ignore, "none"))
		if mode != "config" {
			argv = append(argv, "--secret-config", ws.config)
		}
		return argv
	}
	switch c.Name {
	case "sast":
		cfg, err := sastRules(opts.SASTRules)
		if err != nil {
			return nil, "", err
		}
		if strings.HasPrefix(cfg, "-") {
			return nil, "", fmt.Errorf("sast rules %q must not start with '-'", cfg)
		}
		// Rule ids as the rules write them (the finding identity holds the
		// rule id). opengrep has no metrics and refuses --metrics; its
		// version check is off unless asked for. --dataflow-traces: a taint
		// finding carries the path from the source to the sink
		// (dataflow_trace, the finding's data_flow); both engines take it.
		// --disable-nosem and --x-ignore-semgrepignore-files: an inline
		// ignore comment or a .semgrepignore in the scanned tree is the
		// author's claim, not a decision; the results are reported and the
		// claims go to OpenCTEM as requests (internal/claims). The paths a
		// default ignore file would skip are excluded here instead, from the
		// pipeline, not the repository.
		argv := []string{c.Tool, "scan", "--json", "--output", out, "--config", cfg,
			"--disable-version-check", "--no-rewrite-rule-ids", "--dataflow-traces", "--quiet",
			"--disable-nosem", "--x-ignore-semgrepignore-files"}
		for _, x := range DefaultSASTExcludes {
			argv = append(argv, "--exclude", x)
		}
		format := importer.FormatOpengrep
		switch c.Tool {
		case "opengrep":
		case "semgrep":
			argv = append(argv, "--metrics=off")
			format = importer.FormatSemgrep
		default:
			return nil, "", fmt.Errorf("no sast engine %q", c.Tool)
		}
		if CommitID(opts.BaselineCommit) {
			argv = append(argv, "--baseline-commit", opts.BaselineCommit)
		}
		// These engines run in the target directory (Run sets it).
		return append(argv, "."), format, nil
	case "secrets":
		// --exit-code 0: findings are not an error; the gate decides.
		// Never --verbose: it prints every raw secret to the log.
		// betterleaks reads .gitleaksignore and .betterleaksignore at the
		// root of what it scans, whatever --gitleaks-ignore-path says, and no
		// flag turns that off. An entry hides a result when it names the
		// result's path, so the files are scanned through a link whose name
		// nobody can know in advance; the commits are read from the
		// repository's .git directory, where the checkout's file is not looked
		// for. A copy of the tree without those files would not depend on how
		// names are matched, but costs the size of the checkout on every run;
		// selfCheck proves the matching on each run instead.
		mode := []string{"betterleaks", "dir", ws.source + "/"}
		switch {
		case CommitID(opts.BaselineCommit):
			// A pull or merge request: only the commits the change adds,
			// every one of them (a secret added then removed in the same
			// change is still leaked in its history).
			mode = ws.history.args(opts.BaselineCommit + "..HEAD")
		case opts.AllHistory:
			// A scheduled scan of the whole history: a secret removed from
			// the files is still leaked in every clone of the repository.
			mode = ws.history.args(allCommits)
		}
		return append(mode, betterleaksArgs(out, ws.ignore)...), importer.FormatBetterleaks, nil
	case "sca":
		// --list-all-pkgs: the package graph tells each finding whether its
		// dependency is direct, the path that brings it in and its lockfile
		// line; the report then keeps only the packages the findings need
		// (keepFindingDependencies).
		return append(trivy("fs", "--scanners", "vuln", "--list-all-pkgs"), opts.Target), importer.FormatTrivy, nil
	case "iac":
		return append(trivy("config"), opts.Target), importer.FormatTrivy, nil
	case "container":
		img := strings.TrimSpace(opts.Image)
		if err := CheckImageRef(img); err != nil {
			return nil, "", err
		}
		return append(trivy("image", "--scanners", "vuln"), img), importer.FormatTrivy, nil
	}
	return nil, "", fmt.Errorf("no tool for capability %q", c.Name)
}

// sastRules resolves the rules a sast scan runs: the ones set, else the
// image's rules pack, else the registry pack.
func sastRules(set string) (string, error) {
	cfg := strings.TrimSpace(set)
	packed := false
	if fi, err := os.Stat(PackDir); err == nil && fi.IsDir() {
		packed = true
	}
	switch {
	case cfg == PackRules && !packed:
		return "", fmt.Errorf("sast rules %q: this image has no rules pack (use the ci-opengrep image)", cfg)
	case cfg == PackRules, cfg == "" && packed:
		return PackDir, nil
	case cfg == "":
		return DefaultSASTRules, nil
	}
	return cfg, nil
}

// imageRef is a container image reference: [registry[:port]/]path[:tag][@digest].
var imageRef = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*(:[0-9]+)?(/[a-z0-9]+([._-][a-z0-9]+)*)*(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(@sha256:[a-f0-9]{64})?$`)

// CheckImageRef refuses anything but a plain image reference (no option,
// no scheme, no local path).
func CheckImageRef(ref string) error {
	if ref == "" {
		return errors.New("the container capability needs an image reference (--image)")
	}
	if len(ref) > 512 || !imageRef.MatchString(ref) {
		return fmt.Errorf("%q is not a container image reference", ref)
	}
	return nil
}

// acceptedExit reports whether a non-zero exit still produced a usable
// report. semgrep and opengrep exit 1 when they found something (with
// --error) and 2+ on errors; the report is read either way and its
// absence is the error.
func acceptedExit(tool string, err error) bool {
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return false
	}
	return (tool == "semgrep" || tool == "opengrep") && ee.ExitCode() == 1
}

// Version asks a tool for its version ("" when it cannot say).
func Version(ctx context.Context, tool string, environ func() []string) string {
	var args []string
	switch tool {
	case "semgrep", "opengrep", "trivy":
		args = []string{"--version"}
	case "betterleaks":
		args = []string{"version"}
	default:
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	env := allowedEnv(environ(), "", false, "")
	bin, err := lookPath(tool, env)
	if err != nil {
		return ""
	}
	cmd := exec.CommandContext(ctx, bin, args...) // #nosec G204 -- fixed tool names
	cmd.Env = env
	b, err := cmd.Output()
	if err != nil {
		return ""
	}
	return parseVersion(string(b))
}

var versionRe = regexp.MustCompile(`v?(\d+\.\d+\.\d+[0-9A-Za-z.+-]*)`)

func parseVersion(s string) string {
	if m := versionRe.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return ""
}

// defaultConfigEnv selects betterleaks' built-in rules unless the pipeline
// configured betterleaks through its environment: without one of those
// variables betterleaks reads .betterleaks.toml or .gitleaks.toml from the
// scanned tree.
func defaultConfigEnv(tool string, env []string) []string {
	if tool != "betterleaks" {
		return nil
	}
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		switch k {
		case "BETTERLEAKS_CONFIG", "GITLEAKS_CONFIG", "BETTERLEAKS_CONFIG_TOML", "GITLEAKS_CONFIG_TOML":
			return nil
		}
	}
	return []string{"BETTERLEAKS_CONFIG_TOML=" + builtinBetterleaksConfig}
}

// builtinBetterleaksConfig is betterleaks' default rule set and nothing else.
const builtinBetterleaksConfig = "[extend]\nuseDefault = true\n"

// toolEnv is the environment each tool needs on top of the filtered one.
// The checkout usually belongs to another user than the scanner (a
// container): git then refuses it as a dubious-ownership repository and
// semgrep loses its file list. Exactly the scanned directory is trusted,
// for this process only (command-scope configuration), never every
// directory.
func toolEnv(tool, dir, target, root string) []string {
	env := []string{"TMPDIR=" + dir}
	trusted := []string{target, root}
	if tool == "betterleaks" {
		trusted = append(trusted, gitDir(target, root)) // git runs inside it
	}
	env = append(env, trustedForGit(trusted...)...)
	switch tool {
	case "semgrep":
		env = append(env, "SEMGREP_SEND_METRICS=off", "SEMGREP_ENABLE_VERSION_CHECK=0")
	case "opengrep":
		// Its log and settings ($XDG_CONFIG_HOME/.opengrep) go to the
		// private output directory, not the job's home.
		env = append(env, "XDG_CONFIG_HOME="+dir)
	case "trivy":
		env = append(env, "TRIVY_NO_PROGRESS=true")
	}
	return env
}

// lookPath finds a tool on the PATH of the environment the tool runs with
// (not the parent's), so what is checked is what runs.
func lookPath(name string, env []string) (string, error) {
	pathEnv := ""
	for _, kv := range env {
		if strings.HasPrefix(kv, "PATH=") {
			pathEnv = strings.TrimPrefix(kv, "PATH=")
		}
	}
	for _, dir := range filepath.SplitList(pathEnv) {
		if dir == "" || !filepath.IsAbs(dir) {
			continue // a relative PATH entry would run a file from the scanned repository
		}
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0 {
			return p, nil
		}
	}
	return "", &toolMissingError{name: name}
}

// ErrToolMissing: the capability's tool is not installed on the runner (not
// on PATH). The scan fails; it is never skipped as if it were clean.
var ErrToolMissing = errors.New("the tool is not installed")

type toolMissingError struct{ name string }

func (e *toolMissingError) Error() string {
	return fmt.Sprintf("%s is not installed (not found on PATH); use the ghcr.io/openctemio/ci-%s image", e.name, e.name)
}

func (e *toolMissingError) Is(target error) bool { return target == ErrToolMissing }

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- our own private temp file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxOutput+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxOutput {
		return nil, fmt.Errorf("the report is larger than %d MB", maxOutput>>20)
	}
	return data, nil
}

// tailWriter keeps the last n bytes: a tool prints its fatal error last,
// after any amount of warnings.
type tailWriter struct {
	buf []byte
	n   int
}

func (t *tailWriter) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if len(t.buf) > 2*t.n {
		t.buf = append(t.buf[:0], t.buf[len(t.buf)-t.n:]...)
	}
	return len(p), nil
}

func (t *tailWriter) String() string {
	if len(t.buf) > t.n {
		return string(t.buf[len(t.buf)-t.n:])
	}
	return string(t.buf)
}

// hasTrivyDB reports whether a trivy cache directory holds a database.
func hasTrivyDB(cache string) bool {
	fi, err := os.Stat(filepath.Join(cache, "db", "trivy.db"))
	return err == nil && fi.Mode().IsRegular()
}

// writableDir reports whether this process can create files in dir
// (creating it when it does not exist yet).
func writableDir(dir string) bool {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false
	}
	f, err := os.CreateTemp(dir, ".openctem-ci-write-")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

// Hint is the fix for a tool failure whose error output says what went
// wrong, "" when there is none to give. It starts with "; fix: ".
func Hint(tool, stderr string) string {
	s := strings.ToLower(stderr)
	has := func(subs ...string) bool {
		for _, x := range subs {
			if strings.Contains(s, x) {
				return true
			}
		}
		return false
	}
	switch {
	case has("no space left on device"):
		return "; fix: the runner ran out of disk space (the temporary directory or the tool's cache); give the job more space or point TMPDIR at a larger volume"
	case has("x509:", "certificate signed by unknown authority", "certificate verify failed"):
		return "; fix: the tool does not trust a TLS certificate on its way out (a TLS inspecting proxy or a private " +
			"registry): set SSL_CERT_FILE (and REQUESTS_CA_BUNDLE for the sast engine) to a PEM bundle with your CA " +
			"and the public roots"
	case tool == "trivy" && has("failed to download vulnerability db", "failed to download java db", "failed to download artifact",
		"oci download error", "db error"):
		return "; fix: trivy downloads its vulnerability database when it runs; on a runner without internet access " +
			"mirror the database and set TRIVY_DB_REPOSITORY (and TRIVY_JAVA_DB_REPOSITORY for Java), or keep a " +
			"populated cache volume outside the checkout in TRIVY_CACHE_DIR; behind a proxy set HTTPS_PROXY " +
			"(see the air-gapped section of docs/gitlab.md)"
	case (tool == "opengrep" || tool == "semgrep") && has("failed to download", "could not resolve", "connection error",
		"network is unreachable", "name or service not known", "temporary failure in name resolution"):
		return "; fix: a registry rules pack is fetched when the scan runs; on a runner without internet access use " +
			"the image's rules pack (--sast-rules openctem, the default in ci-opengrep) or rules in the repository"
	case has("permission denied", "read-only file system"):
		return "; fix: the job's user cannot write a directory the tool needs; run the image as its user (uid " +
			"1001) or set TMPDIR and TRIVY_CACHE_DIR to writable volumes outside the checkout"
	}
	return ""
}

// lastLines keeps the last n lines of s.
func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}

var commitIDRE = regexp.MustCompile(`^[0-9a-f]{7,64}$`)

// CommitID reports whether s is a lower-case hexadecimal commit id.
func CommitID(s string) bool { return commitIDRE.MatchString(s) }
