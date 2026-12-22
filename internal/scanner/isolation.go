package scanner

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

// The scanned tree is written by the author of the change under review. It
// must not steer the scanner that judges it. Three things keep it out:
//
//   - the tool starts in an empty directory of this run, so a configuration
//     file it looks for by default is never one of the tree's, whatever name
//     a later version adds, and it is also given our own (empty) files;
//   - its environment is an allow list of names per tool (toolEnvNames), and
//     a registry login goes only to the registries of the scan
//     (registryLogin);
//   - the report goes to a file in the private directory of the run.
//
// Configuration comes from the pipeline (flags and environment the workflow
// sets), and exceptions go to the platform (.openctem.yml exception requests,
// approved there). What the tree holds is named in Result.UnusedConfig, so
// that nobody relies on a file that has no effect.

// configFiles are the files a tool reads by default from the directory it
// runs in or scans.
var configFiles = map[string][]string{
	"trivy":       {"trivy.yaml", "trivy.yml", ".trivyignore", ".trivyignore.yaml", ".trivyignore.yml", "trivy-secret.yaml"},
	"betterleaks": {".betterleaks.toml", ".gitleaks.toml", ".betterleaksignore", ".gitleaksignore"},
}

// unusedConfig lists the tool's configuration and ignore files in the scanned
// directory and the repository root, by name.
func unusedConfig(tool string, env []string, trees ...string) []string {
	var found []string
	for _, name := range configFiles[tool] {
		for _, tree := range trees {
			if tree == "" {
				continue
			}
			path := filepath.Join(tree, name)
			if path == envValue(env, "BETTERLEAKS_CONFIG") || path == envValue(env, "GITLEAKS_CONFIG") {
				continue // the pipeline chose it
			}
			if _, err := os.Lstat(path); err == nil && !slices.Contains(found, name) {
				found = append(found, name)
			}
		}
	}
	return found
}

// baseEnv are the variables every tool may see: what it needs to run, reach
// the network through a proxy and trust a private CA.
var baseEnv = []string{
	"PATH", "HOME", "USER", "LANG", "LC_ALL", "TZ",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
	"SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE",
	"XDG_CACHE_HOME", "XDG_CONFIG_HOME",
}

// toolEnvNames are the variables a pipeline may set for one tool. No
// credential is here (registryLogin), and nothing that sends the scan or its
// report elsewhere: trivy has no server mode, module, plugin or output here.
var toolEnvNames = map[string][]string{
	"trivy": {
		"TRIVY_CACHE_DIR", "TRIVY_DB_REPOSITORY", "TRIVY_JAVA_DB_REPOSITORY", "TRIVY_CHECKS_BUNDLE_REPOSITORY",
		"TRIVY_SKIP_DB_UPDATE", "TRIVY_SKIP_JAVA_DB_UPDATE", "TRIVY_SKIP_CHECK_UPDATE", "TRIVY_OFFLINE_SCAN",
		"TRIVY_INSECURE", "TRIVY_TIMEOUT", "TRIVY_PARALLEL", "TRIVY_SEVERITY", "TRIVY_IGNORE_UNFIXED", "TRIVY_PLATFORM",
		"TRIVY_SKIP_DIRS", "TRIVY_SKIP_FILES", "TRIVY_PKG_TYPES", "TRIVY_PKG_RELATIONSHIPS", "TRIVY_IGNORE_STATUS",
		"TRIVY_DETECTION_PRIORITY", "TRIVY_DISTRO", "TRIVY_IMAGE_SRC", "TRIVY_MAX_IMAGE_SIZE", "TRIVY_VEX", "TRIVY_SKIP_VEX_REPO_UPDATE",
		"TRIVY_MISCONFIG_SCANNERS", "TRIVY_DISABLE_TELEMETRY", "TRIVY_SKIP_VERSION_CHECK",
	},
	"semgrep":     {"SEMGREP_RULES", "SEMGREP_TIMEOUT"},
	"opengrep":    {"SEMGREP_RULES", "SEMGREP_TIMEOUT"},
	"betterleaks": {"BETTERLEAKS_CONFIG", "GITLEAKS_CONFIG", "BETTERLEAKS_CONFIG_TOML", "GITLEAKS_CONFIG_TOML"},
}

// imageEnv are the variables of a local container runtime: an image scan
// may read the image from it.
var imageEnv = []string{"DOCKER_HOST", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY"}

// pathEnv hold a path a pipeline may give relative to the checkout.
var pathEnv = []string{"TRIVY_CACHE_DIR", "BETTERLEAKS_CONFIG", "GITLEAKS_CONFIG"}

// allowedEnv is the environment of one run: the names on the lists, with
// paths made absolute (from is the directory they are relative to).
func allowedEnv(environ []string, tool string, image bool, from string) []string {
	names := append(slices.Clone(baseEnv), toolEnvNames[tool]...)
	if image {
		names = append(names, imageEnv...)
	}
	var out []string
	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || !slices.Contains(names, k) {
			continue
		}
		if slices.Contains(pathEnv, k) && strings.TrimSpace(v) != "" && !filepath.IsAbs(v) {
			v = filepath.Join(from, v)
		}
		out = append(out, k+"="+v)
	}
	return out
}

// notPassed names the variables a pipeline set for the tool that it does not
// get, so that a setting never loses its effect without a word. The registry
// login is not named: registryLogin hands it over.
func notPassed(environ []string, tool string) []string {
	prefix := map[string]string{"trivy": "TRIVY_", "semgrep": "SEMGREP_", "opengrep": "SEMGREP_", "betterleaks": "BETTERLEAKS_"}[tool]
	known := append(slices.Clone(toolEnvNames[tool]), "TRIVY_USERNAME", "TRIVY_PASSWORD", "TRIVY_REGISTRY_TOKEN", "TRIVY_NO_PROGRESS", "TRIVY_QUIET",
		"SEMGREP_SEND_METRICS", "SEMGREP_ENABLE_VERSION_CHECK")
	var out []string
	for _, kv := range environ {
		k, _, ok := strings.Cut(kv, "=")
		if ok && prefix != "" && strings.HasPrefix(k, prefix) && !slices.Contains(known, k) && !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

func envValue(environ []string, name string) string {
	v := ""
	for _, kv := range environ {
		if k, val, ok := strings.Cut(kv, "="); ok && k == name {
			v = val // the last one wins, as in exec
		}
	}
	return strings.TrimSpace(v)
}

// dockerHub is the key of Docker Hub in a docker configuration.
const dockerHub = "https://index.docker.io/v1/"

// registryOf is the registry of an image or artifact reference, as a docker
// configuration names it.
func registryOf(ref string) string {
	first, _, ok := strings.Cut(ref, "/")
	if !ok || (!strings.ContainsAny(first, ".:") && first != "localhost") || first == "docker.io" || first == "index.docker.io" {
		return dockerHub
	}
	return first
}

// registryLogin writes the docker configuration of one trivy run into dir and
// returns the environment that names it. trivy sends TRIVY_USERNAME and
// TRIVY_PASSWORD to every registry it talks to, so they are never passed on:
// the login is stored for the registry of the scanned image and for the
// registries the pipeline named for trivy's own data, and for no other. The
// same registries keep the login of the job's own docker configuration.
func registryLogin(environ []string, image, dir string) ([]string, error) {
	var hosts []string
	add := func(ref string) {
		if h := registryOf(ref); !slices.Contains(hosts, h) {
			hosts = append(hosts, h)
		}
	}
	if image != "" {
		add(image)
	}
	for _, k := range []string{"TRIVY_DB_REPOSITORY", "TRIVY_JAVA_DB_REPOSITORY", "TRIVY_CHECKS_BUNDLE_REPOSITORY"} {
		for _, ref := range strings.Split(envValue(environ, k), ",") {
			if ref = strings.TrimSpace(ref); ref != "" {
				add(ref)
			}
		}
	}
	type login struct {
		Auth          string `json:"auth,omitempty"`
		Username      string `json:"username,omitempty"`
		Password      string `json:"password,omitempty"`
		IdentityToken string `json:"identitytoken,omitempty"`
		RegistryToken string `json:"registrytoken,omitempty"`
	}
	type config struct {
		Auths       map[string]login  `json:"auths,omitempty"`
		CredsStore  string            `json:"credsStore,omitempty"`
		CredHelpers map[string]string `json:"credHelpers,omitempty"`
	}
	from := envValue(environ, "DOCKER_CONFIG")
	if from == "" {
		if home := envValue(environ, "HOME"); home != "" {
			from = filepath.Join(home, ".docker")
		}
	}
	var have config
	if from != "" {
		if b, err := os.ReadFile(filepath.Join(from, "config.json")); err == nil { // #nosec G304 -- the job's own docker configuration
			if err := json.Unmarshal(b, &have); err != nil {
				return nil, fmt.Errorf("the docker configuration in %s is not readable JSON", from)
			}
		}
	}
	out := config{Auths: map[string]login{}, CredHelpers: map[string]string{}}
	user, _, _ := strings.Cut(envValue(environ, "TRIVY_USERNAME"), ",")
	pass, _, _ := strings.Cut(envValue(environ, "TRIVY_PASSWORD"), ",")
	token := envValue(environ, "TRIVY_REGISTRY_TOKEN")
	for _, h := range hosts {
		switch {
		case token != "":
			out.Auths[h] = login{RegistryToken: token}
		case user != "" && pass != "":
			out.Auths[h] = login{Auth: base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))}
		case have.CredHelpers[h] != "":
			out.CredHelpers[h] = have.CredHelpers[h]
		case have.CredsStore != "":
			out.CredHelpers[h] = have.CredsStore
		default:
			for _, k := range []string{h, "https://" + h, "http://" + h} {
				if l, ok := have.Auths[k]; ok {
					out.Auths[h] = l
					break
				}
			}
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	cfg := filepath.Join(dir, "docker")
	if err := os.Mkdir(cfg, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(cfg, "config.json"), b, 0o600); err != nil {
		return nil, err
	}
	return []string{"DOCKER_CONFIG=" + cfg}, nil
}

// mavenSettings names a Maven settings.xml for a scan of files.
const mavenSettings = "OPENCTEM_MAVEN_SETTINGS"

// fileScanHome is the home directory of a trivy run that scans files. The
// tree decides which hosts trivy asks for a parent or a module (a pom.xml, a
// Terraform source), and trivy sends a login of ~/.m2/settings.xml to any
// repository a pom.xml gives the same id. So the job's home, with its Maven,
// git and Terraform logins, is not used: only its local Maven repository is
// linked, and the database cache stays where it was. A pipeline that needs a
// login for private parents names a settings file in OPENCTEM_MAVEN_SETTINGS.
func fileScanHome(environ, env []string, runDir, dir string) ([]string, error) {
	home := filepath.Join(dir, "home")
	m2 := filepath.Join(home, ".m2")
	if err := os.MkdirAll(m2, 0o700); err != nil {
		return nil, err
	}
	if h := envValue(env, "HOME"); h != "" {
		if repo := filepath.Join(h, ".m2", "repository"); isDir(repo) {
			_ = os.Symlink(repo, filepath.Join(m2, "repository")) // without it trivy asks the repositories
		}
	}
	if p := envValue(environ, mavenSettings); p != "" {
		b, err := os.ReadFile(p) // #nosec G304 G703 -- the pipeline's own path
		if err != nil {
			return nil, fmt.Errorf("%s: %w", mavenSettings, err)
		}
		if err := os.WriteFile(filepath.Join(m2, "settings.xml"), b, 0o600); err != nil { // #nosec G703 -- a file of this run
			return nil, err
		}
	}
	out := []string{"HOME=" + home}
	if cache := trivyCacheDir(env, runDir); cache != "" {
		out = append(out, "TRIVY_CACHE_DIR="+cache)
	}
	return out, nil
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// workspace is the private directory of one run.
type workspace struct {
	// dir holds everything below; out is the report.
	dir, out string
	// cwd is the empty directory the tool starts in.
	cwd string
	// config and ignore are the configuration and ignore file the tool is
	// given: empty.
	config, ignore string
	// history is set for a scan of commits.
	history *history
	// source is a link to the scanned directory with a name nobody can know
	// in advance (betterleaks, see Command).
	source string
}

func newWorkspace(dir, target string) (*workspace, error) {
	w := &workspace{dir: dir, out: filepath.Join(dir, "report.json"), cwd: filepath.Join(dir, "cwd"),
		config: filepath.Join(dir, "config.yaml"), ignore: filepath.Join(dir, "ignore")}
	for _, d := range []string{w.cwd, w.ignore} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return nil, err
		}
	}
	// "{}": trivy refuses secret rules without any content.
	for f, content := range map[string]string{w.config: "{}\n", filepath.Join(w.ignore, "none"): ""} {
		if err := os.WriteFile(f, []byte(content), 0o600); err != nil {
			return nil, err
		}
	}
	if target != "" {
		var err error
		if w.source, err = privateLink(dir, target); err != nil {
			return nil, err
		}
	}
	return w, nil
}

// privateLink links to target under a name nobody can know in advance.
func privateLink(dir, target string) (string, error) {
	n := make([]byte, 16)
	if _, err := rand.Read(n); err != nil {
		return "", err
	}
	link := filepath.Join(dir, "source-"+hex.EncodeToString(n))
	return link, os.Symlink(target, link)
}

// gitDir is the .git directory of a checkout: the target's, else the one of
// the repository around it (root). A worktree or a submodule has a file there
// that names it. One that cannot be read is left for the tool to refuse.
func gitDir(target, root string) string {
	p := filepath.Join(target, ".git")
	if _, err := os.Lstat(p); err != nil && root != "" {
		p = filepath.Join(root, ".git")
	}
	if b, err := os.ReadFile(p); err == nil { // #nosec G304 -- the checkout's own .git file
		if d, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "gitdir: "); ok {
			if !filepath.IsAbs(d) {
				d = filepath.Join(filepath.Dir(p), d)
			}
			return d
		}
	}
	return p
}

// history is how git reads the commits of one repository for betterleaks.
type history struct {
	dir string
	// logOpts are options of git log, env its environment.
	logOpts, env []string
}

// newHistory keeps the tree from hiding a commit's content from the scan:
//
//   - a .gitattributes entry (-diff, binary) makes git log print "Binary files
//     differ" instead of the lines: --text prints them whatever it says;
//   - the repository's own .git/config can name programs git log starts (a
//     signature check, a text conversion, an external diff) and a remote it
//     fetches missing objects from, with a command: all of it is off. A
//     missing object then fails the scan;
//   - git log prints nothing for a merge commit, so what only the merge itself
//     adds is not seen: it is compared with the merge git makes on its own.
//     git writes that merge to an object directory of this run. A git older
//     than 2.35 cannot do this, and shows no merge commit.
func newHistory(ctx context.Context, env []string, gitDir, private string) (*history, error) {
	h := &history{dir: gitDir, logOpts: []string{"--no-show-signature", "--no-textconv", "--no-ext-diff", "--text"},
		env: []string{"GIT_NO_LAZY_FETCH=1", "GIT_ALLOW_PROTOCOL="}}
	run := func(args ...string) string {
		git, err := lookPath("git", env)
		if err != nil {
			return ""
		}
		cmd := exec.CommandContext(ctx, git, args...) // #nosec G204 -- fixed arguments
		cmd.Dir = private
		cmd.Env = append(slices.Clone(env), trustedForGit(gitDir)...)
		b, _ := cmd.Output()
		return strings.TrimSpace(string(b))
	}
	var major, minor int
	_, _ = fmt.Sscanf(run("version"), "git version %d.%d", &major, &minor)
	atLeast := func(n int) bool { return major > 2 || (major == 2 && minor >= n) }
	if objects := run("--git-dir="+gitDir, "rev-parse", "--path-format=absolute", "--git-path", "objects"); atLeast(35) && objects != "" {
		own, err := os.MkdirTemp(private, "objects-")
		if err != nil {
			return nil, err
		}
		h.logOpts = append(h.logOpts, "--remerge-diff")
		h.env = append(h.env, "GIT_OBJECT_DIRECTORY="+own, "GIT_ALTERNATE_OBJECT_DIRECTORIES="+objects)
	}
	return h, nil
}

// args are the betterleaks arguments that read this history.
func (h *history) args(revisions string) []string {
	return []string{"betterleaks", "git", h.dir, "--log-opts=" + strings.Join(append(slices.Clone(h.logOpts), revisions), " ")}
}

// allCommits is what betterleaks reads when it gets no range.
const allCommits = "--full-history --all"

// trustedForGit makes git accept repositories another user owns, as the
// checkout of a container job is. No repository names a program for git to
// run when it lists files (core.fsmonitor).
func trustedForGit(dirs ...string) []string {
	var trusted []string
	for _, d := range dirs {
		if d != "" && !slices.Contains(trusted, d) {
			trusted = append(trusted, d)
		}
	}
	if len(trusted) == 0 {
		return nil
	}
	n := len(trusted)
	env := []string{fmt.Sprintf("GIT_CONFIG_COUNT=%d", n+1), fmt.Sprintf("GIT_CONFIG_KEY_%d=core.fsmonitor", n), fmt.Sprintf("GIT_CONFIG_VALUE_%d=false", n)}
	for i, d := range trusted {
		env = append(env, fmt.Sprintf("GIT_CONFIG_KEY_%d=safe.directory", i), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, d))
	}
	return env
}

// betterleaksArgs are the options of every betterleaks run. --exit-code 0:
// findings are not an error; the gate decides. Never --verbose: it prints
// every raw secret to the log.
func betterleaksArgs(out, ignore string) []string {
	return []string{"--report-format", "json", "--report-path", out,
		"--exit-code", "0", "--no-banner", "--ignore-gitleaks-allow", "--gitleaks-ignore-path", ignore}
}

// selfCheckSecret is no credential: a value of the right shape.
const selfCheckSecret = "ghp_" + "a8Kd02LmQx7Zr4Tn6Vb1Yc3Wf5Hj9Gs0PeUi"

// selfCheck scans a small tree of ours the way the real one is scanned. It
// holds a made-up secret and ignore files that name it in every form the tool
// knows. When the secret is not found, an ignore file of the scanned tree
// could hide a real one, and the run fails instead of passing as clean.
func (w *workspace) selfCheck(ctx context.Context, bin string, env []string, commits bool) error {
	tree := filepath.Join(w.dir, "check")
	fail := func(why string) error {
		return fmt.Errorf("betterleaks did not pass the self-check of this run (%s): "+
			"an ignore file in the repository could hide a secret, so the scan is not accepted", why)
	}
	if err := os.MkdirAll(filepath.Join(tree, "sub"), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tree, "sub", "app.yaml"), []byte("tok: "+selfCheckSecret+"\n"), 0o600); err != nil {
		return err
	}
	link, err := privateLink(w.dir, tree)
	if err != nil {
		return err
	}
	mode, commit := []string{"betterleaks", "dir", link + "/"}, ""
	if commits {
		if err := os.WriteFile(filepath.Join(tree, ".gitattributes"), []byte("* binary\n"), 0o600); err != nil {
			return err
		}
		bin, err := lookPath("git", env)
		if err != nil {
			return fail("git is not installed")
		}
		git := func(args ...string) (string, error) {
			cmd := exec.CommandContext(ctx, bin, append([]string{"-c", "user.name=check", "-c", "user.email=check@example.com",
				"-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...) // #nosec G204 -- fixed arguments
			cmd.Dir = tree
			cmd.Env = append(append(slices.Clone(env), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null"), trustedForGit(tree)...)
			b, err := cmd.Output()
			return strings.TrimSpace(string(b)), err
		}
		for _, args := range [][]string{{"init", "-q"}, {"add", "."}, {"commit", "-qm", "check"}} {
			if _, err := git(args...); err != nil {
				return fail("git " + args[0] + ": " + err.Error())
			}
		}
		if commit, err = git("rev-parse", "HEAD"); err != nil {
			return fail("git rev-parse: " + err.Error())
		}
		h, err := newHistory(ctx, env, filepath.Join(tree, ".git"), w.dir)
		if err != nil {
			return err
		}
		mode, env = h.args(allCommits), append(slices.Clone(env), h.env...)
	}
	var entries []string
	for _, f := range []string{"sub/app.yaml", "./sub/app.yaml", "app.yaml", filepath.Join(tree, "sub", "app.yaml")} {
		entries = append(entries, f+":github-pat:1", commit+":"+f+":github-pat:1")
	}
	for _, name := range []string{".gitleaksignore", ".betterleaksignore"} {
		if err := os.WriteFile(filepath.Join(tree, name), []byte(strings.Join(entries, "\n")+"\n"), 0o600); err != nil {
			return err
		}
	}
	report := filepath.Join(w.dir, "check.json")
	cmd := exec.CommandContext(ctx, bin, append(mode[1:], betterleaksArgs(report, w.ignore)...)...) // #nosec G204 -- fixed arguments
	cmd.Dir = w.cwd
	cmd.Env = append(append(slices.Clone(env), "BETTERLEAKS_CONFIG=", "GITLEAKS_CONFIG=", "GITLEAKS_CONFIG_TOML=",
		"BETTERLEAKS_CONFIG_TOML="+builtinBetterleaksConfig), trustedForGit(tree, filepath.Join(tree, ".git"))...)
	if err := cmd.Run(); err != nil {
		return fail(err.Error())
	}
	b, err := os.ReadFile(report) // #nosec G304 -- written by the run above
	if err != nil {
		return fail("no report")
	}
	var found []struct{ RuleID, File string }
	if err := json.Unmarshal(w.shorten(b, link), &found); err != nil {
		return fail("its report is not readable")
	}
	for _, f := range found {
		if f.RuleID == "github-pat" && f.File == "sub/app.yaml" {
			return nil
		}
	}
	return fail("a known secret was not reported")
}

// shorten takes the private link out of the paths of a report.
func (w *workspace) shorten(report []byte, link string) []byte {
	return bytes.ReplaceAll(report, []byte(link+"/"), nil)
}

// relative makes the report name paths as if the tool had scanned ".": the
// private link and the absolute target are how it was started, not where the
// results are.
func (w *workspace) relative(tool, target string, report []byte) []byte {
	switch tool {
	case "betterleaks":
		if w.source != "" {
			return w.shorten(report, w.source)
		}
	case "trivy":
		if name, err := json.Marshal(target); err == nil && target != "" {
			return bytes.Replace(report, append([]byte(`"ArtifactName": `), name...), []byte(`"ArtifactName": "."`), 1)
		}
	}
	return report
}
