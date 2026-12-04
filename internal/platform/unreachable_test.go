package platform

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"syscall"
	"testing"
)

func TestUnreachable(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"503", &StatusError{Status: 503}, true},
		{"500 wrapped", fmt.Errorf("upload results: %w", &StatusError{Status: 500}), true},
		{"429", &StatusError{Status: 429}, true},
		{"408", &StatusError{Status: 408}, true},
		{"400", &StatusError{Status: 400}, false},
		{"403 runner outdated", &StatusError{Status: 403, Code: "RUNNER_OUTDATED"}, false},
		{"refused token", fmt.Errorf("%w: no trust", ErrRefused), false},
		{"no aggregate", ErrNoAggregate, false},
		{"cancelled job", fmt.Errorf("x: %w", context.Canceled), false},
		{"deadline", fmt.Errorf("evaluate: %w", context.DeadlineExceeded), true},
		{"connection refused", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}, true},
		{"reset", fmt.Errorf("Post: %w", syscall.ECONNRESET), true},
		{"eof", fmt.Errorf("Post: %w", io.EOF), true},
		{"dns timeout", &net.DNSError{Err: "timeout", Name: "x", IsTimeout: true}, true},
		{"dns no such host", &net.DNSError{Err: "no such host", Name: "openctem.example", IsNotFound: true}, false},
		{"unknown CA", fmt.Errorf("Post: %w", x509.UnknownAuthorityError{}), false},
		{"other", errors.New("CI token exchange: unexpected response"), false},
	} {
		if got := Unreachable(tc.err); got != tc.want {
			t.Errorf("%s: Unreachable = %v, want %v", tc.name, got, tc.want)
		}
	}
	if TrustHint(fmt.Errorf("x: %w", x509.UnknownAuthorityError{})) == "" || TrustHint(io.EOF) != "" {
		t.Fatal("TrustHint")
	}
}

// The errors the client really returns are classified the same way.
func TestUnreachableRealErrors(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	err := get(srv.URL) // a certificate this client does not trust
	if err == nil || Unreachable(err) || TrustHint(err) == "" {
		t.Fatalf("self-signed certificate: %v (Unreachable %v)", err, Unreachable(err))
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	_ = l.Close()
	err = get("http://" + addr)
	if !Unreachable(err) {
		t.Fatalf("closed port: %v is not unreachable", err)
	}
}

func get(u string) error {
	resp, err := http.Get(u) //nolint:gosec,noctx // a test request to a local server
	if err == nil {
		_ = resp.Body.Close()
	}
	return err
}
