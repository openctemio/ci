package platform

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"
)

type busyAnswer struct {
	status     int
	retryAfter string
	code       string
	message    string // default "try again later"
}

// busyServer answers each path with its queued busy answers, or with
// always[path] every time, and otherwise succeeds.
type busyServer struct {
	mu     sync.Mutex
	queued map[string][]busyAnswer
	always map[string]busyAnswer
	calls  map[string]int
	// idTokens are the workload tokens the exchange received, bearers the
	// run tokens of the other requests.
	idTokens []string
	bearers  []string
	// firstTTL is the lifetime of the first run token (default 15m).
	firstTTL time.Duration
}

func (s *busyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
	if s.calls == nil {
		s.calls = map[string]int{}
	}
	s.calls[key]++
	if key == "exchange" {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		s.idTokens = append(s.idTokens, fmt.Sprint(m["id_token"]))
	} else {
		_, _ = io.Copy(io.Discard, r.Body)
		s.bearers = append(s.bearers, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	}
	a, busy := s.always[key]
	if q := s.queued[key]; !busy && len(q) > 0 {
		a, busy, s.queued[key] = q[0], true, q[1:]
	}
	if busy {
		if a.retryAfter != "" {
			w.Header().Set("Retry-After", a.retryAfter)
		}
		w.WriteHeader(a.status)
		_, _ = fmt.Fprintf(w, `{"code":%q,"message":%q}`, a.code, cmp.Or(a.message, "try again later"))
		return
	}
	switch key {
	case "exchange":
		ttl := 15 * time.Minute
		if s.calls[key] == 1 && s.firstTTL != 0 {
			ttl = s.firstTTL
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"run_id": "run-1",
			"token": fmt.Sprintf("%s%d", runToken, s.calls[key]), "expires_at": time.Now().Add(ttl)})
	case "results":
		_, _ = w.Write([]byte(`{"findings_created":1}`))
	case "evaluate":
		_, _ = w.Write([]byte(`{"run_id":"run-1","verdict":"pass"}`))
	}
}

// jwtAt is an unsigned token that expires at exp.
func jwtAt(n int, exp time.Time) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc(fmt.Appendf(nil, `{"n":%d,"exp":%d}`, n, exp.Unix())) + ".sig"
}

// busyRun is a run against s. provider is "github" or "gitlab"; ttl is the
// lifetime of each workload token.
func busyRun(t *testing.T, s *busyServer, provider string, ttl time.Duration, set func(*Config)) *Run {
	t.Helper()
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	var getenv func(string) string
	var client *http.Client
	if provider == ProviderGitHub {
		var mu sync.Mutex
		n := 0
		ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			n++
			_ = json.NewEncoder(w).Encode(map[string]string{"value": jwtAt(n, time.Now().Add(ttl))})
		}))
		t.Cleanup(ts.Close)
		env := map[string]string{"GITHUB_ACTIONS": "true", "ACTIONS_ID_TOKEN_REQUEST_URL": ts.URL + "/token",
			"ACTIONS_ID_TOKEN_REQUEST_TOKEN": "req-token", EnvTenantID: "t1", EnvAPIURL: srv.URL}
		getenv, client = func(k string) string { return env[k] }, ts.Client()
	} else {
		env := map[string]string{"GITLAB_CI": "true", DefaultIDTokenVar: jwtAt(1, time.Now().Add(ttl)),
			EnvTenantID: "t1", EnvAPIURL: srv.URL, EnvTokenCache: "off"}
		getenv, client = func(k string) string { return env[k] }, srv.Client()
	}
	cfg := ConfigFromEnv(getenv)
	cfg.HTTPClient = client
	if set != nil {
		set(&cfg)
	}
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	takeWaits()
	return r
}

func total(w []time.Duration) (sum time.Duration) {
	for _, d := range w {
		sum += d
	}
	return sum
}

var emptyReport = &ctis.Report{Version: ctis.SchemaVersion}

func TestBusyIsNotOutage(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"429", &StatusError{Status: 429}, true},
		{"503 with Retry-After", &StatusError{Status: 503, RetryAfter: "30"}, true},
		{"uploads still being applied", &StatusError{Status: 503, Code: "INGEST_PENDING"}, true},
		{"wrapped", fmt.Errorf("upload: %w", &StatusError{Status: 429}), true},
		{"503 alone", &StatusError{Status: 503}, false},
		{"502 with Retry-After", &StatusError{Status: 502, RetryAfter: "30"}, false},
		{"500", &StatusError{Status: 500}, false},
		{"no connection", platformTransport(errors.New("connection refused")), false},
		{"refused", ErrRefused, false},
		{"nil", nil, false},
	} {
		if got := Busy(tc.err); got != tc.want {
			t.Errorf("%s: Busy = %v, want %v", tc.name, got, tc.want)
		}
	}
	// A busy answer is not a failed attempt: with no retries at all the job
	// still waits and gets its answer at every step.
	s := &busyServer{queued: map[string][]busyAnswer{
		"exchange": {{status: 429, retryAfter: "5"}},
		"results":  {{status: 503, retryAfter: "5"}},
		"evaluate": {{status: 429, retryAfter: "5"}},
	}}
	r := busyRun(t, s, ProviderGitLab, time.Hour, func(c *Config) { c.Retries = -1 })
	if _, err := r.Upload(context.Background(), emptyReport); err != nil {
		t.Fatalf("upload: %v", err)
	}
	if v, err := r.Evaluate(context.Background(), 0); err != nil || v.Failed() {
		t.Fatalf("verdict: %v", err)
	}
	if w := takeWaits(); len(w) != 3 || total(w) != 15*time.Second {
		t.Fatalf("waits %v, want the three Retry-After", w)
	}
}

func TestBusyWaitsWithinTheBudget(t *testing.T) {
	ctx := context.Background()
	t.Run("one budget for sign-in, upload and verdict", func(t *testing.T) {
		busy := busyAnswer{status: 429, retryAfter: "60"}
		s := &busyServer{
			queued: map[string][]busyAnswer{"exchange": {busy, busy, busy, busy}},
			always: map[string]busyAnswer{"results": busy, "evaluate": busy},
		}
		r := busyRun(t, s, ProviderGitLab, time.Hour, nil)
		_, err := r.Upload(ctx, emptyReport)
		if !Busy(err) {
			t.Fatalf("upload: %v, want busy", err)
		}
		if w := total(takeWaits()); w < 8*time.Minute || w > defaultGateWait {
			t.Fatalf("waited %s, want up to the budget %s", w, defaultGateWait)
		}
		if _, err := r.Evaluate(ctx, 0); !Busy(err) {
			t.Fatalf("verdict: %v, want busy", err)
		}
		if w := takeWaits(); len(w) != 0 {
			t.Fatalf("the budget is spent, yet the verdict waited %v", w)
		}
	})
	t.Run("without Retry-After", func(t *testing.T) {
		s := &busyServer{always: map[string]busyAnswer{"results": {status: 429}}}
		r := busyRun(t, s, ProviderGitLab, time.Hour, func(c *Config) { c.GateWait = 2 * time.Minute })
		if _, err := r.Upload(ctx, emptyReport); !Busy(err) {
			t.Fatalf("upload: %v, want busy", err)
		}
		w := takeWaits()
		if total(w) < time.Minute || total(w) > 2*time.Minute || len(w) < 4 {
			t.Fatalf("waits %v, want a growing backoff within 2m", w)
		}
	})
	t.Run("told not to wait keeps the short retries", func(t *testing.T) {
		busy := busyAnswer{status: 429, retryAfter: "1"}
		for _, path := range []string{"exchange", "results", "evaluate"} {
			s := &busyServer{always: map[string]busyAnswer{path: busy}}
			r := busyRun(t, s, ProviderGitLab, time.Hour, func(c *Config) { c.GateWait = -1 })
			_, err := r.Upload(ctx, emptyReport)
			if path == "evaluate" {
				_, err = r.Evaluate(ctx, 0)
			}
			if !Busy(err) || len(takeWaits()) != 3 || s.calls[path] != 4 {
				t.Fatalf("%s: %v, %d requests, want the request and three retries", path, err, s.calls[path])
			}
		}
		s := &busyServer{always: map[string]busyAnswer{"results": busy}}
		r := busyRun(t, s, ProviderGitLab, time.Hour, func(c *Config) { c.GateWait = -1 })
		if _, err := r.UploadFile(ctx, writeFile(t, "{}")); !Busy(err) || s.calls["results"] != 4 {
			t.Fatalf("file: %v, %d requests", err, s.calls["results"])
		}
	})
	t.Run("told not to wait asks once while uploads are applied", func(t *testing.T) {
		s := &busyServer{always: map[string]busyAnswer{"evaluate": {status: 503, retryAfter: "5", code: "INGEST_PENDING"}}}
		r := busyRun(t, s, ProviderGitLab, time.Hour, func(c *Config) { c.GateWait = -1 })
		if _, err := r.Evaluate(ctx, 0); !Busy(err) || s.calls["evaluate"] != 1 {
			t.Fatalf("verdict: %v, %d requests", err, s.calls["evaluate"])
		}
	})
	t.Run("the log says it while it waits", func(t *testing.T) {
		busy := busyAnswer{status: 429, retryAfter: "20"}
		s := &busyServer{always: map[string]busyAnswer{"results": busy}}
		var notes []time.Duration
		r := busyRun(t, s, ProviderGitLab, time.Hour, func(c *Config) {
			c.GateWait = 3 * time.Minute
			c.OnBusyWait = func(waited, _ time.Duration) { notes = append(notes, waited) }
		})
		if _, err := r.Upload(ctx, emptyReport); !Busy(err) {
			t.Fatalf("upload: %v", err)
		}
		takeWaits()
		// At the first wait, then about once a minute.
		if len(notes) < 3 || len(notes) > 4 || notes[0] != 0 {
			t.Fatalf("notes at %v", notes)
		}
	})
	t.Run("a file upload", func(t *testing.T) {
		busy := busyAnswer{status: 429, retryAfter: "60"}
		s := &busyServer{queued: map[string][]busyAnswer{"results": {busy, busy, busy, busy, busy}}}
		r := busyRun(t, s, ProviderGitLab, time.Hour, nil)
		if _, err := r.UploadFile(ctx, writeFile(t, "{}")); err != nil {
			t.Fatalf("upload: %v", err)
		}
		if w := total(takeWaits()); w != 5*time.Minute {
			t.Fatalf("waited %s, want 5m", w)
		}
	})
}

func TestBusyRenewsTheWorkloadToken(t *testing.T) {
	ctx := context.Background()
	busy := map[string][]busyAnswer{"exchange": {{status: 429, retryAfter: "60"}}}
	queue := func() *busyServer {
		return &busyServer{queued: map[string][]busyAnswer{"exchange": busy["exchange"]}}
	}
	t.Run("expired by the time it is sent again", func(t *testing.T) {
		s := queue()
		r := busyRun(t, s, ProviderGitHub, 20*time.Second, nil)
		if _, err := r.Upload(ctx, emptyReport); err != nil {
			t.Fatal(err)
		}
		if len(s.idTokens) != 2 || s.idTokens[0] == s.idTokens[1] {
			t.Fatalf("%d exchanges, want two with different workload tokens", len(s.idTokens))
		}
	})
	t.Run("still valid", func(t *testing.T) {
		s := queue()
		r := busyRun(t, s, ProviderGitHub, time.Hour, nil)
		if _, err := r.Upload(ctx, emptyReport); err != nil {
			t.Fatal(err)
		}
		if len(s.idTokens) != 2 || s.idTokens[0] != s.idTokens[1] {
			t.Fatalf("%d exchanges, want the same workload token twice", len(s.idTokens))
		}
	})
	t.Run("a job with one token gives up as busy", func(t *testing.T) {
		s := queue()
		r := busyRun(t, s, ProviderGitLab, 20*time.Second, nil)
		_, err := r.Upload(ctx, emptyReport)
		if !Busy(err) || errors.Is(err, ErrRefused) {
			t.Fatalf("%v, want busy", err)
		}
		if len(s.idTokens) != 1 || len(takeWaits()) != 0 {
			t.Fatalf("%d exchanges: an expired token must not be sent", len(s.idTokens))
		}
	})
	t.Run("the run token", func(t *testing.T) {
		s := &busyServer{firstTTL: 90 * time.Second,
			queued: map[string][]busyAnswer{"results": {{status: 429, retryAfter: "60"}}}}
		r := busyRun(t, s, ProviderGitHub, time.Hour, nil)
		if _, err := r.Upload(ctx, emptyReport); err != nil {
			t.Fatal(err)
		}
		if len(s.bearers) != 2 || s.bearers[0] == s.bearers[1] {
			t.Fatalf("run tokens %v, want a renewed one after the wait", len(s.bearers))
		}
	})
}

// A fault of the platform's own that comes with Retry-After is an outage,
// not a busy platform: today's few retries, and the error names it.
func TestFaultWithRetryAfterIsNotBusy(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		path string
		busyAnswer
		says string
	}{
		{"exchange", busyAnswer{503, "30", "CI_ISSUER_UNAVAILABLE", "the keys cannot be fetched"},
			"cannot verify the CI provider's token"},
		{"results", busyAnswer{503, "30", "SERVICE_UNAVAILABLE", "CI uploads are not available right now"},
			"is not accepting CI uploads"},
	} {
		s := &busyServer{always: map[string]busyAnswer{tc.path: tc.busyAnswer}}
		r := busyRun(t, s, ProviderGitLab, time.Hour, nil)
		_, err := r.Upload(ctx, emptyReport)
		if err == nil || Busy(err) || !Unreachable(err) || !strings.Contains(err.Error(), tc.says) {
			t.Fatalf("%s: %v, want an outage that says %q", tc.code, err, tc.says)
		}
		if w := takeWaits(); len(w) != 3 || s.calls[tc.path] != 4 {
			t.Fatalf("%s: %d requests, waits %v, want three retries", tc.code, s.calls[tc.path], w)
		}
	}
	// The same code from a full server is busy.
	if !Busy(&StatusError{Status: 503, Code: "SERVICE_UNAVAILABLE", RetryAfter: "3", Message: "Server at capacity, please retry later"}) {
		t.Fatal("a server at capacity is busy")
	}
}
