package platform

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
)

// Unreachable reports whether err means OpenCTEM could not be reached or
// could not answer: a request to it that got no HTTP answer (no connection,
// a reset or cut connection, a time limit, a resolver that does not answer),
// or an answer that says the platform, or a proxy or load balancer in front
// of it, is overloaded or broken (408, 429, 5xx). Those are outages: the
// customer's build is not at fault, and by default a job does not fail for
// one (scan, gate and upload --on-upload-error).
//
// Anything else is not an outage and keeps failing the job: a refused token
// (401/403, a trust configuration that does not admit the job), a request
// the platform rejects (another 4xx), an answer that is not the platform's
// (a body that does not decode), a certificate the job does not trust or a
// TLS alert, a host name that does not exist (a wrong OPENCTEM_API_URL), the
// CI provider's own token endpoint failing, an older platform without
// aggregate runs, or a cancelled job.
//
// A connection refused counts as an outage: from the runner it cannot be told
// apart from a platform that is down, so a blocked egress or a wrong port
// passes with the warning too (the log names the address).
func Unreachable(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, ErrRefused) || errors.Is(err, ErrNoAggregate) {
		return false
	}
	var se *StatusError
	if errors.As(err, &se) {
		return se.Status == http.StatusRequestTimeout || se.Status == http.StatusTooManyRequests || se.Status >= 500
	}
	var te *transportError
	if !errors.As(err, &te) {
		return false // not a request to OpenCTEM that got no answer
	}
	var alert tls.AlertError
	if certificateError(err) || errors.As(err, &alert) {
		return false
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		// A name that does not exist is a configuration error; a resolver
		// that does not answer is an outage.
		return !dns.IsNotFound
	}
	return true
}

// transportError marks a request to OpenCTEM that got no HTTP answer.
type transportError struct{ err error }

func (e *transportError) Error() string { return e.err.Error() }
func (e *transportError) Unwrap() error { return e.err }

// platformTransport marks err as a request to OpenCTEM without an answer.
func platformTransport(err error) error {
	if err == nil {
		return nil
	}
	return &transportError{err: err}
}

// certificateError reports whether err is a TLS certificate the job does not
// trust (a private CA that is not configured, a wrong host name).
func certificateError(err error) bool {
	var (
		ua  x509.UnknownAuthorityError
		ci  x509.CertificateInvalidError
		he  x509.HostnameError
		cve *tls.CertificateVerificationError
	)
	return errors.As(err, &ua) || errors.As(err, &ci) || errors.As(err, &he) || errors.As(err, &cve)
}

// TrustHint is the fix to add to a TLS certificate error, "" for any other
// error.
func TrustHint(err error) string {
	if err == nil || !certificateError(err) {
		return ""
	}
	return "the job does not trust OpenCTEM's TLS certificate: set SSL_CERT_FILE to a PEM bundle with your CA (and the public roots) as a CI/CD variable"
}
