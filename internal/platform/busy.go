package platform

// A busy platform is not an outage. It answers 429, 503 with Retry-After, or
// 503 INGEST_PENDING: it is there and says when to ask again. The job waits
// for it, within one budget for all its requests (sign-in, upload and
// verdict; Config.GateWait). A busy answer does not use up a retry. When the
// budget is spent the change is not judged yet.
//
// A fault is not busy, even when it says when to ask again (fault): the
// platform cannot do the work, so the outage path applies.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

// tokenMargin: a workload token with less life left than this when a request
// is sent again is renewed.
const tokenMargin = 30 * time.Second

// fault names the replies that carry Retry-After but report something broken
// rather than a busy platform; "" for any other reply.
func fault(e *StatusError) string {
	switch {
	case e.Code == codeIssuerUnavailable:
		return "OpenCTEM cannot verify the CI provider's token"
	// A platform at capacity answers with the same code: only the message
	// differs.
	case e.Code == codeUnavailable && strings.HasSuffix(e.Message, msgUploadsUnavailable):
		return "OpenCTEM is not accepting CI uploads (uploads unavailable)"
	}
	return ""
}

// The platform's replies that report a fault.
const (
	codeIssuerUnavailable = "CI_ISSUER_UNAVAILABLE"
	codeUnavailable       = "SERVICE_UNAVAILABLE"
	msgUploadsUnavailable = "CI uploads are not available right now"
)

// waitsFor reports whether a request answered with err is sent again under
// the wait budget. With no budget (OPENCTEM_GATE_WAIT=0) a busy reply gets
// the short retries of any transient failure; an upload still being applied
// is asked for once.
func (r *Run) waitsFor(err error) bool {
	var se *StatusError
	if !Busy(err) || !errors.As(err, &se) {
		return false
	}
	return r.cfg.gateWait() > 0 || se.Code == codeIngestPend
}

// Busy reports whether err is the platform saying it is busy. An error a Run
// returns that is Busy means the job stopped waiting for it. Every Busy
// error is also Unreachable.
func Busy(err error) bool {
	var se *StatusError
	if !errors.As(err, &se) || fault(se) != "" {
		return false
	}
	switch se.Status {
	case http.StatusTooManyRequests:
		return true
	case http.StatusServiceUnavailable:
		return se.RetryAfter != "" || se.Code == codeIngestPend
	}
	return false
}

// credential is what authenticates a request that is sent again after a wait.
type credential interface {
	// outlives reports whether the request can still be authenticated at t.
	outlives(t time.Time) bool
	// renew returns the bearer to send now, given the one sent last.
	renew(ctx context.Context, bearer string) (string, error)
}

// waitBusy waits before a request answered busy (the n-th time, after took)
// is sent again. false: stop waiting, because the budget does not hold
// another wait, the credential would have expired, or ctx ended.
func (r *Run) waitBusy(ctx context.Context, err error, n int, took time.Duration, cred credential) bool {
	var se *StatusError
	if !errors.As(err, &se) {
		return false
	}
	var wait time.Duration
	if se.Code == codeIngestPend {
		wait = gateRetryWait(se.RetryAfter)
	} else {
		wait = max(backoff(n, se.RetryAfter), time.Second)
	}
	r.busyMu.Lock()
	spent := r.busySpent
	ok := spent+took+wait <= r.cfg.gateWait() && cred.outlives(time.Now().Add(wait))
	note := ok && r.cfg.OnBusyWait != nil && spent >= r.busyNoteAt
	if ok {
		r.busySpent += took + wait
	}
	if note {
		r.busyNoteAt = (spent/time.Minute + 1) * time.Minute
	}
	r.busyMu.Unlock()
	if note {
		// Said while waiting, so a job stopped by its own time limit has it
		// in its log.
		r.cfg.OnBusyWait(spent, r.cfg.gateWait())
	}
	return ok && sleep(ctx, wait) == nil
}

// runCredential is the run token of the requests on a run: bearer renews it
// when it is about to expire.
type runCredential struct{ r *Run }

func (runCredential) outlives(time.Time) bool { return true }

func (c runCredential) renew(ctx context.Context, _ string) (string, error) { return c.r.bearer(ctx) }

// workloadCredential is the CI job's own token, which the sign-in carries in
// its body. GitHub and Azure mint a new one on request; elsewhere the job
// holds one token and cannot sign in once it has expired.
type workloadCredential struct {
	r    *Run
	body map[string]any
	// due is when the request is to be sent again.
	due time.Time
}

func (c *workloadCredential) outlives(t time.Time) bool {
	c.due = t
	exp := c.expiry()
	return canMint(c.r.provider) || exp.IsZero() || exp.After(t)
}

// renew puts a new token into the body when the one there will have expired
// (or does not say when it does). r.mu is held by the caller.
func (c *workloadCredential) renew(ctx context.Context, bearer string) (string, error) {
	if !canMint(c.r.provider) {
		return bearer, nil
	}
	if exp := c.expiry(); !exp.IsZero() && exp.After(c.due.Add(tokenMargin)) {
		return bearer, nil
	}
	tok, err := c.r.idToken(ctx)
	if err != nil {
		return "", err
	}
	c.body["id_token"] = tok
	return bearer, nil
}

// expiry is the exp claim of the job's token, zero when it cannot be read.
// The claim is not verified: it only decides when to renew; the platform
// verifies the token.
func (c *workloadCredential) expiry() time.Time {
	tok, _ := c.body["id_token"].(string)
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return time.Time{}
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}
	}
	var claims struct {
		Exp float64 `json:"exp"`
	}
	if json.Unmarshal(raw, &claims) != nil || claims.Exp <= 0 {
		return time.Time{}
	}
	return time.Unix(int64(claims.Exp), 0)
}
