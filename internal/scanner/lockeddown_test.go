package scanner

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The tool's last lines are what the error shows: a tool prints its fatal
// error after any amount of warnings.
func TestRunErrorShowsTheEndOfTheOutput(t *testing.T) {
	bin := t.TempDir()
	script := "#!/bin/sh\ni=0\nwhile [ $i -lt 3000 ]; do echo \"WARN noise line $i\" >&2; i=$((i+1)); done\n" +
		"echo 'FATAL init error: DB error: failed to download vulnerability DB' >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(bin, "trivy"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	_, err := Run(context.Background(), capOf(t, "sca"), Options{Target: t.TempDir(), Timeout: time.Minute,
		Environ: func() []string { return []string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + home} }})
	if err == nil || !strings.Contains(err.Error(), "failed to download vulnerability DB") {
		t.Fatalf("the fatal line is missing: %v", err)
	}
	if !strings.Contains(err.Error(), "TRIVY_DB_REPOSITORY") {
		t.Fatalf("no fix for an air-gapped runner: %v", err)
	}
}

func TestTailWriter(t *testing.T) {
	w := &tailWriter{n: 10}
	for i := 0; i < 100; i++ {
		_, _ = w.Write([]byte("abcdefghij"))
	}
	_, _ = w.Write([]byte("0123456789"))
	if w.String() != "0123456789" || len(w.buf) > 20 {
		t.Fatalf("%q (%d bytes kept)", w.String(), len(w.buf))
	}
}

// A runner that starts the image as another user cannot write the image's
// trivy cache: trivy gets a private cache of the run instead of failing.
func TestRunUsesPrivateTrivyCacheWhenNotWritable(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes everywhere")
	}
	bin := t.TempDir()
	script := `#!/bin/sh
out=""
while [ $# -gt 0 ]; do [ "$1" = "--output" ] && out="$2"; shift; done
[ -n "$out" ] && printf '{"SchemaVersion":2,"ArtifactName":".","ArtifactType":"filesystem","Results":[],"cache":"%s"}' "$TRIVY_CACHE_DIR" > "$out"
exit 0
`
	if err := os.WriteFile(filepath.Join(bin, "trivy"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(t.TempDir(), "locked")
	if err := os.MkdirAll(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	cache := filepath.Join(locked, "trivy")
	var log bytes.Buffer
	res, err := Run(context.Background(), capOf(t, "sca"), Options{Target: t.TempDir(), Timeout: time.Minute, Stderr: &log,
		Environ: func() []string { return []string{"PATH=" + bin + ":/usr/bin:/bin", "TRIVY_CACHE_DIR=" + cache} }})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(res.Output), `"cache":"`+cache+`"`) || !strings.Contains(string(res.Output), "trivy-cache") {
		t.Fatalf("trivy ran with the unwritable cache: %s", res.Output)
	}
	if !strings.Contains(log.String(), "not writable") {
		t.Fatalf("no log line: %q", log.String())
	}
	// A read-only cache that holds a database is kept (a mounted volume).
	if err := os.Chmod(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(cache, "db"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache, "db", "trivy.db"), []byte("db"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cache, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(cache, 0o700) })
	res, err = Run(context.Background(), capOf(t, "sca"), Options{Target: t.TempDir(), Timeout: time.Minute,
		Environ: func() []string { return []string{"PATH=" + bin + ":/usr/bin:/bin", "TRIVY_CACHE_DIR=" + cache} }})
	if err != nil || !strings.Contains(string(res.Output), `"cache":"`+cache+`"`) {
		t.Fatalf("a read-only cache with a database was replaced: %v %s", err, res.Output)
	}
	// A writable cache is used as configured.
	ok := filepath.Join(t.TempDir(), "trivy")
	res, err = Run(context.Background(), capOf(t, "sca"), Options{Target: t.TempDir(), Timeout: time.Minute,
		Environ: func() []string { return []string{"PATH=" + bin + ":/usr/bin:/bin", "TRIVY_CACHE_DIR=" + ok} }})
	if err != nil || !strings.Contains(string(res.Output), `"cache":"`+ok+`"`) {
		t.Fatalf("a writable cache was replaced: %v %s", err, res.Output)
	}
}

func TestHint(t *testing.T) {
	for _, tc := range []struct{ tool, stderr, want string }{
		{"trivy", "FATAL init error: DB error: failed to download vulnerability DB", "TRIVY_DB_REPOSITORY"},
		{"trivy", "write /tmp/x: no space left on device", "disk space"},
		{"opengrep", "Failed to download configuration from https://semgrep.dev/c/p/default: Could not resolve host", "rules pack"},
		{"trivy", "x509: certificate signed by unknown authority", "SSL_CERT_FILE"},
		{"trivy", "mkdir /home/openctem/.cache: permission denied", "uid"},
		{"trivy", "failed to download vulnerability DB: Get https://mirror.gcr.io/v2/: tls: failed to verify certificate: x509: certificate signed by unknown authority", "SSL_CERT_FILE"},
		{"betterleaks", "something else", ""},
	} {
		if got := Hint(tc.tool, tc.stderr); (tc.want == "" && got != "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s %q: %q", tc.tool, tc.stderr, got)
		}
	}
}
