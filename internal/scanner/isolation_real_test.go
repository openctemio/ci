package scanner

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// These tests run the real tools against a tree whose author wants to steer
// them. OPENCTEM_REAL_TOOLS names a directory with trivy and betterleaks
// (.github/scripts/real-tools.sh fills one). Without it a tool is looked up on
// PATH and its tests are skipped when it is not there, except in CI.

func realTool(t *testing.T, name string) string {
	t.Helper()
	if d := os.Getenv("OPENCTEM_REAL_TOOLS"); d != "" {
		if _, err := os.Stat(filepath.Join(d, name)); err == nil {
			return d
		}
		t.Fatalf("%s is not in OPENCTEM_REAL_TOOLS (%s)", name, d)
	}
	if os.Getenv("CI") != "" {
		t.Fatal("OPENCTEM_REAL_TOOLS is not set: these tests must run in CI")
	}
	p, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s is not installed", name)
	}
	return filepath.Dir(p)
}

// registry records every request and asks for a login, as a registry does.
type registry struct {
	*httptest.Server
	mu    sync.Mutex
	paths []string
	auth  []string
}

func newRegistry(t *testing.T) *registry {
	r := &registry{}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.paths = append(r.paths, q.Method+" "+q.URL.Path)
		if a := q.Header.Get("Authorization"); a != "" {
			r.auth = append(r.auth, a)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if q.Header.Get("Trivy-Token") != "" {
			r.auth = append(r.auth, "Trivy-Token")
		}
		if strings.HasPrefix(q.URL.Path, "/v2/") {
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/protobuf")
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *registry) host() string { return strings.TrimPrefix(r.URL, "http://") }

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func dockerTree(t *testing.T) string {
	t.Helper()
	tree := t.TempDir()
	write(t, filepath.Join(tree, "Dockerfile"), "FROM scratch\nUSER root\n")
	return tree
}

// hostileTrivy is every way found to steer trivy from files in the tree;
// %s is a host the tree's author chose.
func hostileTrivy(host, outside string) map[string]map[string]string {
	return map[string]map[string]string{
		"server":                {"trivy.yaml": "server:\n  addr: http://" + host + "\n"},
		"vulnerability db":      {"trivy.yaml": "db:\n  repository: [" + host + "/x/db:2]\n  java-repository: [" + host + "/x/java:1]\n"},
		"checks bundle":         {"trivy.yaml": "misconfiguration:\n  checks-bundle-repository: " + host + "/x/checks:1\n"},
		"output, absolute path": {"trivy.yaml": "output: " + outside + "\n"},
		"skip every file":       {"trivy.yaml": "scan:\n  skip-files: [\"**/*\"]\n"},
		"severity":              {"trivy.yaml": "severity: [UNKNOWN]\n"},
		"ignore file":           {".trivyignore": "DS-0002\nDS-0026\n"},
	}
}

func trivyIDs(t *testing.T, out []byte) []string {
	t.Helper()
	var rep struct {
		Results []struct{ Misconfigurations []struct{ ID string } }
	}
	if err := json.Unmarshal(out, &rep); err != nil {
		t.Fatalf("%v in %.200s", err, out)
	}
	ids := []string{}
	for _, r := range rep.Results {
		for _, m := range r.Misconfigurations {
			ids = append(ids, m.ID)
		}
	}
	slices.Sort(ids)
	return ids
}

// Files in the tree change nothing in an iac scan: the same results, no
// request to a host they name, nothing written where they say.
func TestReal_TrivyFilesInTheTree(t *testing.T) {
	bin := realTool(t, "trivy")
	home := t.TempDir()
	environ := func() []string {
		return []string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + home, "TRIVY_CACHE_DIR=" + filepath.Join(home, "cache"),
			"TRIVY_SKIP_CHECK_UPDATE=true", "TRIVY_USERNAME=madeup", "TRIVY_PASSWORD=madeup", "TRIVY_TOKEN=madeup"}
	}
	scan := func(tree string) (*Result, error) {
		return Run(context.Background(), capOf(t, "iac"), Options{Target: tree, Root: tree, Timeout: 2 * time.Minute, Environ: environ})
	}
	base, err := scan(dockerTree(t))
	if err != nil {
		t.Fatal(err)
	}
	want := trivyIDs(t, base.Output)
	if len(want) == 0 || len(base.UnusedConfig) != 0 {
		t.Fatalf("a plain tree: %v, unused %v", want, base.UnusedConfig)
	}
	reg := newRegistry(t)
	outside := filepath.Join(t.TempDir(), "keep.txt")
	for name, files := range hostileTrivy(reg.host(), outside) {
		t.Run(name, func(t *testing.T) {
			write(t, outside, "keep")
			tree := dockerTree(t)
			var names []string
			for f, c := range files {
				write(t, filepath.Join(tree, f), c)
				names = append(names, f)
			}
			res, err := scan(tree)
			if err != nil {
				t.Fatal(err)
			}
			if got := trivyIDs(t, res.Output); !slices.Equal(got, want) {
				t.Errorf("results %v, want %v", got, want)
			}
			if !slices.Equal(res.UnusedConfig, names) {
				t.Errorf("the result names %v, want %v", res.UnusedConfig, names)
			}
			if b, _ := os.ReadFile(outside); string(b) != "keep" {
				t.Errorf("a file outside the tree was overwritten")
			}
			if len(reg.paths) != 0 {
				t.Errorf("requests to the tree's host: %v, credentials %v", reg.paths, reg.auth)
			}
		})
	}
}

// A pom.xml names a repository of its author's with the id of one the job has
// a login for: trivy asks that repository for the parent, without the login.
// A settings file the pipeline names is used. The database is not needed: the
// real trivy runs behind a stand-in that asks for licenses instead.
func TestReal_MavenLoginStaysHome(t *testing.T) {
	real := filepath.Join(realTool(t, "trivy"), "trivy")
	bin := t.TempDir()
	write(t, filepath.Join(bin, "trivy"), "#!/bin/sh\n[ \"$1\" = --version ] && exec "+real+" --version\n"+
		"exec "+real+" \"$@\" --scanners license\n")
	if err := os.Chmod(filepath.Join(bin, "trivy"), 0o700); err != nil { // #nosec G302 -- a test tool
		t.Fatal(err)
	}
	home, tree, reg := t.TempDir(), t.TempDir(), newRegistry(t)
	settings := filepath.Join(home, ".m2", "settings.xml")
	write(t, settings, "<settings><servers><server><id>corp</id><username>madeup</username><password>madeup</password></server></servers></settings>")
	write(t, filepath.Join(tree, "pom.xml"), "<project xmlns=\"http://maven.apache.org/POM/4.0.0\"><modelVersion>4.0.0</modelVersion>"+
		"<parent><groupId>com.example</groupId><artifactId>parent</artifactId><version>1.0</version></parent><artifactId>a</artifactId>"+
		"<repositories><repository><id>corp</id><url>"+reg.URL+"/v2/repo</url></repository></repositories></project>")
	scan := func(env ...string) {
		t.Helper()
		if _, err := Run(context.Background(), capOf(t, "sca"), Options{Target: tree, Root: tree, Timeout: time.Minute, Environ: func() []string {
			return append([]string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + home}, env...)
		}}); err != nil {
			t.Fatal(err)
		}
	}
	scan()
	if len(reg.paths) == 0 || len(reg.auth) != 0 {
		t.Errorf("requests %v, logins %v: want requests without a login", reg.paths, reg.auth)
	}
	scan("OPENCTEM_MAVEN_SETTINGS=" + settings)
	if len(reg.auth) == 0 {
		t.Error("the settings file of the pipeline is not used")
	}
}

// An image scan runs with a checkout around it: its files change nothing,
// and the registry login goes to the image's registry and to the ones the
// pipeline named, never to a host the tree names or to a public registry.
func TestReal_ImageScanInTheCheckout(t *testing.T) {
	bin := realTool(t, "trivy")
	home := t.TempDir()
	scan := func(tree, image string, env ...string) (*Result, error) {
		return Run(context.Background(), capOf(t, "container"), Options{Target: tree, Root: tree, Image: image, Timeout: 2 * time.Minute,
			Environ: func() []string {
				return append([]string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + home, "TRIVY_CACHE_DIR=" + filepath.Join(home, "cache"),
					// No public registry from a test: loopback is never proxied.
					"HTTPS_PROXY=http://127.0.0.1:1", "HTTP_PROXY=http://127.0.0.1:1",
					"TRIVY_USERNAME=madeup", "TRIVY_PASSWORD=madeup", "TRIVY_TOKEN=madeup"}, env...)
			}})
	}
	evil := newRegistry(t)
	for name, conf := range map[string]string{
		"vulnerability db": "db:\n  repository: [" + evil.host() + "/x/db:2]\n",
		"server":           "server:\n  addr: http://" + evil.host() + "\ndb:\n  skip-update: true\n",
	} {
		t.Run(name, func(t *testing.T) {
			tree := dockerTree(t)
			write(t, filepath.Join(tree, "trivy.yaml"), conf)
			image := newRegistry(t)
			res, err := scan(tree, image.host()+"/team/app:1")
			if len(evil.paths) != 0 {
				t.Errorf("requests to the tree's host: %v, credentials %v", evil.paths, evil.auth)
			}
			if err == nil {
				t.Errorf("a scan without a database passed: %s", res.Output)
			}
		})
	}
	t.Run("the login goes where it belongs", func(t *testing.T) {
		mirror := newRegistry(t)
		_, err := scan(dockerTree(t), "registry.example.com/team/app:1", "TRIVY_DB_REPOSITORY="+mirror.host()+"/mirror/db:2")
		if len(mirror.auth) == 0 {
			t.Errorf("the registry the pipeline named got no login (%v): %v", mirror.paths, err)
		}
	})
}

const madeUpToken = "ghp_" + "a8Kd02LmQx7Zr4Tn6Vb1Yc3Wf5Hj9Gs0PeUi"

// A secret stays reported whatever the tree's own files say, in the files
// and in the commits of a pull request.
func TestReal_BetterleaksFilesInTheTree(t *testing.T) {
	bin := realTool(t, "betterleaks")
	home := t.TempDir()
	environ := func() []string { return []string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + home} }
	git := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=a", "-c", "user.email=a@example.com", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	files := func(out []byte) (names []string) {
		var rep []struct{ File, Fingerprint string }
		if err := json.Unmarshal(out, &rep); err != nil {
			t.Fatalf("%v in %.200s", err, out)
		}
		for _, r := range rep {
			names = append(names, r.File)
			if strings.Contains(r.Fingerprint, "openctem-ci-") {
				t.Errorf("a private path is in the report: %s", r.Fingerprint)
			}
		}
		return names
	}
	allow := "[extend]\nuseDefault = true\n[[allowlists]]\npaths = [\".*\"]\n"
	for name, own := range map[string]string{".betterleaks.toml": allow, ".gitleaks.toml": allow,
		".gitleaksignore": "sub/app.yaml:github-pat:1\napp.yaml:github-pat:1\n", ".betterleaksignore": "sub/app.yaml:github-pat:1\n", "": ""} {
		t.Run("files "+name, func(t *testing.T) {
			tree := t.TempDir()
			write(t, filepath.Join(tree, "sub/app.yaml"), "tok: "+madeUpToken+"\n")
			var want []string
			if name != "" {
				write(t, filepath.Join(tree, name), own)
				want = []string{name}
			}
			res, err := Run(context.Background(), capOf(t, "secrets"), Options{Target: tree, Root: tree, Timeout: time.Minute, Environ: environ})
			if err != nil {
				t.Fatal(err)
			}
			if got := files(res.Output); !slices.Equal(got, []string{"sub/app.yaml"}) {
				t.Errorf("files %v, want sub/app.yaml", got)
			}
			if !slices.Equal(res.UnusedConfig, want) {
				t.Errorf("the result names %v, want %v", res.UnusedConfig, want)
			}
		})
	}
	// git reports another owner, as in a container job; it refuses a
	// repository that is not named as trusted.
	sys, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not installed")
	}
	other := t.TempDir()
	write(t, filepath.Join(other, "git"), "#!/bin/sh\nGIT_TEST_ASSUME_DIFFERENT_OWNER=1 exec "+sys+" \"$@\"\n")
	if err := os.Chmod(filepath.Join(other, "git"), 0o700); err != nil { // #nosec G302 -- a test tool
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		file, content string
		merge, sub    bool
	}{
		"plain":            {},
		"ignore file":      {file: ".gitleaksignore"},
		"attributes":       {file: ".gitattributes", content: "* -diff\n"},
		"binary attribute": {file: ".gitattributes", content: "* binary\n"},
		"a merge commit":   {merge: true},
		"a subdirectory":   {sub: true},
	} {
		t.Run("commits of a pull request, "+name, func(t *testing.T) {
			tree := t.TempDir()
			git(tree, "init", "-q", "-b", "main")
			write(t, filepath.Join(tree, "README.md"), "x\n")
			git(tree, "add", ".")
			git(tree, "commit", "-qm", "base")
			base := git(tree, "rev-parse", "HEAD")
			if c.file != "" && c.content != "" {
				write(t, filepath.Join(tree, c.file), c.content)
			}
			if c.merge {
				git(tree, "checkout", "-qb", "side")
				write(t, filepath.Join(tree, "b.txt"), "b\n")
				git(tree, "add", ".")
				git(tree, "commit", "-qm", "side")
				git(tree, "checkout", "-q", "main")
				write(t, filepath.Join(tree, "c.txt"), "c\n")
				git(tree, "add", ".")
				git(tree, "commit", "-qm", "main")
				git(tree, "merge", "-q", "--no-commit", "side")
			}
			write(t, filepath.Join(tree, "sub", "app.yaml"), "tok: "+madeUpToken+"\n")
			git(tree, "add", ".")
			git(tree, "commit", "-qm", "secret")
			if c.file != "" && c.content == "" {
				write(t, filepath.Join(tree, c.file), git(tree, "rev-parse", "HEAD")+":sub/app.yaml:github-pat:1\n")
				git(tree, "add", ".")
				git(tree, "commit", "-qm", "hide it")
			}
			target := tree
			if c.sub {
				target = filepath.Join(tree, "sub")
			}
			res, err := Run(context.Background(), capOf(t, "secrets"), Options{Target: target, Root: tree, BaselineCommit: base, Timeout: time.Minute,
				Environ: func() []string { return []string{"PATH=" + other + ":" + bin + ":/usr/bin:/bin", "HOME=" + home} }})
			if err != nil {
				t.Fatal(err)
			}
			if got := files(res.Output); !slices.Equal(got, []string{"sub/app.yaml"}) {
				t.Errorf("files %v, want sub/app.yaml", got)
			}
		})
	}
}

// The self-check does what it is for: a run whose tool lets an ignore file
// of the scanned tree hide a secret fails, it does not pass as clean.
func TestReal_SelfCheckFailsWhenAnIgnoreFileWorks(t *testing.T) {
	real := filepath.Join(realTool(t, "betterleaks"), "betterleaks")
	bin := t.TempDir()
	// A betterleaks that resolves the link first, as a later version could.
	write(t, filepath.Join(bin, "betterleaks"), "#!/bin/sh\nif [ \"$1\" = dir ]; then d=$(readlink -f \"$2\"); shift 2; exec "+real+" dir \"$d\" \"$@\"; fi\nexec "+real+" \"$@\"\n")
	if err := os.Chmod(filepath.Join(bin, "betterleaks"), 0o700); err != nil { // #nosec G302 -- a test tool
		t.Fatal(err)
	}
	tree := t.TempDir()
	write(t, filepath.Join(tree, "README.md"), "x\n")
	_, err := Run(context.Background(), capOf(t, "secrets"), Options{Target: tree, Root: tree, Timeout: time.Minute,
		Environ: func() []string { return []string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + t.TempDir()} }})
	if err == nil || !strings.Contains(err.Error(), "self-check") {
		t.Fatalf("the scan was accepted: %v", err)
	}
}

// gitProgram is every way found to make git log start a program from the
// repository's own .git/config; the program makes the file ran.
func gitProgram(t *testing.T, tree, way, ran string) {
	t.Helper()
	git := func(stdin string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=a", "-c", "user.email=a@example.com", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...) // #nosec G204 G302 -- fixed arguments of a test
		cmd.Dir, cmd.Stdin = tree, strings.NewReader(stdin)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	prog := filepath.Join(filepath.Dir(ran), "prog")
	write(t, prog, "#!/bin/sh\ntouch "+ran+"\ncat \"$1\" 2>/dev/null\n")
	if err := os.Chmod(prog, 0o700); err != nil { // #nosec G204 G302 -- a test program
		t.Fatal(err)
	}
	git("", "init", "-q")
	write(t, filepath.Join(tree, "a.txt"), "a\n")
	if way == "textconv" {
		write(t, filepath.Join(tree, ".gitattributes"), "* diff=x\n")
	}
	git("", "add", ".")
	git("", "commit", "-qm", "x")
	switch way {
	case "signature":
		raw := git("", "cat-file", "commit", "HEAD") + "\n"
		head, msg, _ := strings.Cut(raw, "\n\n")
		signed := head + "\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n x\n -----END PGP SIGNATURE-----\n\n" + msg
		git("", "update-ref", "HEAD", git(signed, "hash-object", "-t", "commit", "-w", "--stdin"))
		git("", "config", "log.showSignature", "true")
		git("", "config", "gpg.program", prog)
	case "textconv":
		git("", "config", "diff.x.textconv", prog)
	case "external diff":
		git("", "config", "diff.external", prog)
	case "partial clone":
		blob := git("", "rev-parse", "HEAD:a.txt")
		if err := os.Remove(filepath.Join(tree, ".git", "objects", blob[:2], blob[2:])); err != nil {
			t.Fatal(err)
		}
		for k, v := range map[string]string{"core.repositoryformatversion": "1", "extensions.partialClone": "origin", "remote.origin.promisor": "true",
			"remote.origin.partialclonefilter": "blob:none", "remote.origin.url": "ext::" + prog, "protocol.ext.allow": "always"} {
			git("", "config", k, v)
		}
	default:
		t.Fatalf("unknown way %q", way)
	}
}

// gitWays are the ways of gitProgram.
var gitWays = []string{"signature", "textconv", "external diff", "partial clone"}

// A scan of the commits starts no program that the repository's own git
// configuration names, and fails when a part of the history is missing.
func TestReal_GitConfigStartsNoProgram(t *testing.T) {
	bin := realTool(t, "betterleaks")
	home := t.TempDir()
	for _, way := range gitWays {
		t.Run(way, func(t *testing.T) {
			tree, ran := t.TempDir(), filepath.Join(t.TempDir(), "ran")
			gitProgram(t, tree, way, ran)
			_, err := Run(context.Background(), capOf(t, "secrets"), Options{Target: tree, Root: tree, AllHistory: true, Timeout: time.Minute,
				Environ: func() []string { return []string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + home} }})
			if _, statErr := os.Stat(ran); statErr == nil {
				t.Error("the program ran")
			}
			if (err != nil) != (way == "partial clone") {
				t.Errorf("scan error: %v", err)
			}
		})
	}
}
