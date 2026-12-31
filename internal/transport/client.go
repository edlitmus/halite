package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/halostat/halostat/internal/certreload"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/tracing"
)

// ErrPending is what a node gets while an operator has not yet decided.
// It is not a failure; the node waits and asks again.
var ErrPending = errors.New("the hub is holding this request for an operator")

// Client is a node's connection to its hub.
//
// It carries the node's certificate once it has one, and the CA it
// pinned at enrollment always: a node that would accept a new CA
// because it was offered one has no identity to defend.
type Client struct {
	// HubURL is the base, https://hub.example:4510.
	HubURL string
	// CAs is what the hub is verified against: the node's ca.crt, which
	// is one CA except while a rotation is under way (SPEC 7.5).
	CAs Roots
	// Cert is the node's own, absent before enrollment.
	Cert *tls.Certificate
	// PQCert is the node's ML-DSA-87 pair, when it holds one. It is
	// presented instead of Cert on a connection where the hub showed its
	// ML-DSA-87 chain, and only there (pqLeafDialer; DIVERGENCE 5.804.5).
	PQCert *tls.Certificate
	// CertFiles, when set, is where Cert comes from: it is read again
	// before every request, and a pair that has changed replaces Cert
	// and the connections opened with the old one.
	//
	// For a client that lives as long as its process. A node builds a
	// fresh Client whenever it reconnects, so a renewal reaches it
	// without this; a relay built one at startup and used it for the
	// life of the hub, and that is a worse defect on the client side
	// than on a server's (DIVERGENCE 5.248, 5.250). The upstream
	// revokes the old serial in the same breath as it issues the new
	// one, so a relay renewed by `halostat-node renew --pki-dir` went on
	// presenting a certificate that had just been revoked, and was
	// refused until somebody restarted it. DIVERGENCE 5.254.
	//
	// The connections as well as the certificate, because an HTTP/2
	// connection outlives the handshake that opened it: a new tls.Config
	// over the old pool would go on sending requests down a connection
	// authenticated as the revoked serial, which the hub refuses per
	// request (authenticated, in internal/hub). A new transport
	// guarantees a new handshake; the old one's idle connections are
	// closed, and one in use -- the subscribe stream -- ends when the
	// hub ends it, which it does when it renews.
	CertFiles *certreload.Reloader
	// CAFiles, when set, is where CAs comes from, read again as CertFiles
	// is: a client that lives as long as its process -- a relay's
	// upstream, the API's hub -- otherwise trusts the CA it started with
	// through a CA rotation that has since moved on (5.787). A change
	// replaces the transport, as a new certificate does, so the next
	// request verifies the hub against the new set.
	CAFiles *certreload.CAs
	// PQCertFiles and PQCAFiles are CertFiles and CAFiles for the
	// ML-DSA-87 chain: where PQCert comes from, and a second bundle --
	// ca-mldsa87.crt -- trusted beside CAFiles'. For the API, which
	// builds one Client for the life of its process; without them it had
	// only its P-384 pair and so could not reach a hub under
	// GODEBUG=tlsauth=pq at all (DIVERGENCE 5.804.8). PQCAFiles is read
	// only together with CAFiles.
	PQCertFiles *certreload.Reloader
	PQCAFiles   *certreload.CAs
	// ServerName overrides the name checked in the hub's certificate,
	// for the case where the hub is reached by an address.
	ServerName string
	// Timeout applies to the short request/response endpoints and not
	// to the subscribe stream, which is meant to stay open.
	Timeout time.Duration
	// Observe, when set, is called once per short request with the
	// route it took, the status the hub answered with -- zero when the
	// request never got one -- and how long the whole exchange took.
	//
	// A hook rather than a metrics registry held here, because this
	// package is what a node, the API, and the operator tools all dial
	// the hub with, and only some of them expose metrics. The caller
	// that does decides what the numbers are called.
	Observe func(route string, status int, took time.Duration)

	mu   sync.Mutex
	http *http.Client
	// slots outlives http: a certificate reload or a Reset builds a
	// new transport while requests on the old one still hold theirs,
	// and ShortRequestLimit is per Client, not per transport.
	slots chan struct{}
}

// clientRoute collapses the variable part of a path, so that timing a
// request per job identifier does not make a series per job.
func clientRoute(path string) string {
	// The whole tail here, not the first segment of it: under
	// `/v1/files/` the tail is the file being fetched, so keeping it
	// would be a series per file in the tree.
	if rest, ok := strings.CutPrefix(path, PathFiles); ok && rest != "" {
		return PathFiles + "{path}"
	}
	if rest, ok := strings.CutPrefix(path, PathJob); ok && rest != "" {
		// `/v1/jobs/{jid}/kill` and `/v1/jobs/{jid}` are different
		// routes; the identifier between them is not.
		if _, tail, found := strings.Cut(rest, "/"); found && tail != "" {
			return PathJob + "{jid}/" + tail
		}
		return PathJob + "{jid}"
	}
	return path
}

// observe reports one request to the hook, if there is one.
func (c *Client) observe(path string, started time.Time, status *int) {
	if c.Observe == nil {
		return
	}
	c.Observe(clientRoute(path), *status, time.Since(started))
}

func (c *Client) serverName() (string, error) {
	if c.ServerName != "" {
		return c.ServerName, nil
	}
	u, err := url.Parse(c.HubURL)
	if err != nil {
		return "", fmt.Errorf("the hub address %q: %w", c.HubURL, err)
	}
	if u.Hostname() == "" {
		return "", fmt.Errorf("the hub address %q names no host", c.HubURL)
	}
	return u.Hostname(), nil
}

func (c *Client) client() (*http.Client, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.CAFiles != nil {
		cas := c.CAFiles.Load()
		if c.PQCAFiles != nil {
			cas = append(slices.Clip(cas), c.PQCAFiles.Load()...)
		}
		if !pki.SameCAs(cas, c.CAs) {
			if c.http != nil {
				c.http.CloseIdleConnections()
			}
			c.CAs, c.http = cas, nil
		}
	}
	if c.CertFiles != nil {
		if pair := c.CertFiles.Load(); pair != c.Cert {
			if c.http != nil {
				c.http.CloseIdleConnections()
			}
			c.Cert, c.http = pair, nil
		}
	}
	if c.PQCertFiles != nil {
		if pair := c.PQCertFiles.Load(); pair != c.PQCert {
			if c.http != nil {
				c.http.CloseIdleConnections()
			}
			c.PQCert, c.http = pair, nil
		}
	}
	if c.http != nil {
		return c.http, nil
	}
	name, err := c.serverName()
	if err != nil {
		return nil, err
	}
	var cfg *tls.Config
	if c.Cert != nil {
		cfg = ClientConfig(*c.Cert, c.CAs, name)
	} else {
		cfg = EnrollConfig(c.CAs, name)
	}
	if c.slots == nil {
		c.slots = make(chan struct{}, ShortRequestLimit)
	}
	hub := newHubTransport(cfg)
	if c.Cert != nil && c.PQCert != nil {
		hub = newHubTransportPQ(cfg, *c.Cert, *c.PQCert)
	}
	c.http = &http.Client{
		Transport: streamLimited{slots: c.slots, next: tracePropagating{next: hub}},
	}
	return c.http, nil
}

// tracePropagating puts SPEC 26.3's `traceparent` on every request this
// client makes.
//
// A round tripper rather than a line in each request builder. There are
// ten of those and there will be more, and a header that must be
// remembered at each one is a header that is on nine of them: a file
// fetch traced end to end and a pillar compile that is not would be
// worse than neither, because the gap looks like the hub not
// participating.
//
// It only ever adds the header when the request's context carries a
// span, and a request whose context has none is byte-for-byte what this
// build sent before tracing existed. Nothing here is conditional on
// tracing being configured -- a nil tracer produces no span, which
// produces no header.
//
// Only the hub is on the other end of this client, so there is no
// question of leaking a trace identifier to a third party. The OTLP
// exporter reaches the collector through safehttp instead and does not
// pass through here.
type tracePropagating struct{ next http.RoundTripper }

// CloseIdleConnections passes through to the transport underneath.
// http.Client.CloseIdleConnections looks for this method on its
// RoundTripper and does nothing when it is absent, which this wrapper
// would otherwise make it.
func (t tracePropagating) CloseIdleConnections() {
	if c, ok := t.next.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

func (t tracePropagating) RoundTrip(req *http.Request) (*http.Response, error) {
	if span := tracing.SpanFrom(req.Context()); span != nil {
		// Cloned, because RoundTrip must not modify the request it is
		// given -- net/http retries one, and a mutated header on a
		// retried request is the kind of thing that works until it
		// does not.
		cloned := req.Clone(req.Context())
		tracing.Inject(cloned.Header, span)
		return t.next.RoundTrip(cloned)
	}
	return t.next.RoundTrip(req)
}

// CloseIdleConnections closes the connections this client opened and is
// not using. One in use -- a subscribe stream, a request in flight -- is
// left to finish.
//
// For a caller that replaces one Client with another and is done with
// the first: without it the old client's connections stay open, idle,
// until IdleStreamTimeout, and the hub holds every one of them. The
// node's return poster does this when what it reads from disk changes.
func (c *Client) CloseIdleConnections() {
	c.mu.Lock()
	h := c.http
	c.mu.Unlock()
	if h != nil {
		h.CloseIdleConnections()
	}
}

// Reset drops the cached HTTP client, so that a certificate collected
// or renewed takes effect on the next request.
func (c *Client) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.http = nil
}

// anonymous is a client for the same hub, trusting the same CA, that holds no
// certificate. It copies the fields that say where the hub is and how to
// time and count a request, and none of the ones that say who is asking: Cert
// and CertFiles stay empty, which is what makes the connection an anonymous
// one (client picks EnrollConfig for a client with no certificate).
func (c *Client) anonymous() *Client {
	return &Client{
		HubURL:     c.HubURL,
		CAs:        c.CAs,
		ServerName: c.ServerName,
		Timeout:    c.Timeout,
		Observe:    c.Observe,
	}
}

func (c *Client) url(path string) string {
	return c.HubURL + path
}

func (c *Client) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return 30 * time.Second
}

// post sends a JSON body and decodes a JSON answer, turning the hub's
// error shape back into an error.
func (c *Client) post(ctx context.Context, path string, body, out any) (status int, err error) {
	defer c.observe(path, time.Now(), &status)
	client, err := c.client()
	if err != nil {
		return 0, err
	}
	raw, err := marshal(body)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url(path), bytes.NewReader(raw))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	defer res.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(res.Body, MaxRequestBody))
	if err != nil {
		return res.StatusCode, fmt.Errorf("%s: %w", path, err)
	}
	if res.StatusCode >= 400 {
		err := decodeError(path, payload, res.StatusCode)
		var status *StatusError
		if errors.As(err, &status) {
			status.RetryAfter = retryAfter(res.Header.Get("Retry-After"))
		}
		return res.StatusCode, err
	}
	if out != nil {
		if err := json.Unmarshal(payload, out); err != nil {
			return res.StatusCode, fmt.Errorf("%s answered with something that is not the expected JSON: %w", path, err)
		}
	}
	return res.StatusCode, nil
}

// EncodeBody is the request body post sends for v, byte for byte,
// because it is marshal's own output.
//
// It exists so that a node can ask whether a return fits under
// MaxReturnBody before the hub has to refuse it. Measuring with
// json.Marshal instead would be a second encoder that agrees with this
// one only by coincidence -- it escapes `<`, `>` and `&`, which this
// one does not, and omits the trailing newline -- and a return within a
// few bytes of the limit would be measured as fitting and refused.
func EncodeBody(v any) ([]byte, error) { return marshal(v) }

func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func decodeError(path string, payload []byte, status int) error {
	var e Error
	msg := fmt.Sprintf("the hub answered %d", status)
	code := ""
	if err := json.Unmarshal(payload, &e); err == nil && e.Error != "" {
		msg, code = e.Error, e.Code
	}
	if permanentStatus(status) {
		return &RefusedError{Path: path, Status: status, Code: code, Msg: msg}
	}
	// Typed but not refused: a 5xx is worth retrying, and its code still
	// has to reach the caller. A node distinguishing "this hub compiles
	// no pillar" from "this hub's pillar did not compile" cannot do it
	// on the wording, which is the whole reason codes exist.
	return &StatusError{Path: path, Status: status, Code: code, Msg: msg}
}

// StatusError is a failure the hub reported that may not repeat. It
// carries the stable code so a caller can act on the kind of failure
// rather than on its wording.
type StatusError struct {
	Path   string
	Status int
	Code   string
	Msg    string
	// RetryAfter is what the hub's Retry-After said, in seconds, or zero
	// when it said nothing a caller can use. A 429 from enrollment
	// carries one (issue 321, M-06).
	RetryAfter time.Duration
}

func (e *StatusError) Error() string { return e.Path + ": " + e.Msg }

// retryAfter reads Retry-After's delay-seconds form, the only one the
// hub writes. An HTTP date, a negative number or nonsense is zero, which
// leaves the caller to its own interval.
func retryAfter(v string) time.Duration {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return 0
	}
	return time.Duration(n) * time.Second
}

// RateLimited reports whether err is the hub saying "not so fast", and
// how long it asked for. A caller that can wait should; the request was
// not decided, so it is not a refusal.
func RateLimited(err error) (time.Duration, bool) {
	var status *StatusError
	if errors.As(err, &status) && status.Status == http.StatusTooManyRequests {
		return status.RetryAfter, true
	}
	return 0, false
}

// CodeOf answers with the stable code the hub attached to a failure, or
// an empty string when it attached none.
func CodeOf(err error) string {
	var refused *RefusedError
	if errors.As(err, &refused) {
		return refused.Code
	}
	var status *StatusError
	if errors.As(err, &status) {
		return status.Code
	}
	return ""
}

// RefusedError is an answer that will not change on a retry: the hub
// understood the request and said no.
//
// Typed, because a caller that cannot tell a refusal from a fault
// retries the refusal. A node posting the return of a job the hub has
// no record of did exactly that, five times with backoff, for every
// scheduled run.
type RefusedError struct {
	Path   string
	Status int
	Code   string
	Msg    string
}

func (e *RefusedError) Error() string { return e.Path + ": " + e.Msg }

// permanentStatus reports whether a status means "not on a retry
// either". Timeout and too-many-requests are the two that do not.
func permanentStatus(status int) bool {
	switch status {
	case http.StatusRequestTimeout, http.StatusTooManyRequests:
		return false
	}
	return status >= 400 && status < 500
}

// Permanent reports whether retrying an error is pointless.
func Permanent(err error) bool {
	var refused *RefusedError
	return errors.As(err, &refused)
}

// Health asks the endpoint that needs no certificate and reads nothing.
func (c *Client) Health(ctx context.Context) (string, error) {
	client, err := c.client()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url(PathHealth), nil)
	if err != nil {
		return "", err
	}
	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 4096))
	if err != nil {
		return "", err
	}
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the hub answered %d", res.StatusCode)
	}
	return string(bytes.TrimSpace(body)), nil
}

// Whoami asks the hub which principal this client's certificate is. An
// error is the hub's refusal, or no answer; ErrNoWhoami is a hub too old
// to have the route.
func (c *Client) Whoami(ctx context.Context) (string, error) {
	client, err := c.client()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url(PathWhoami), nil)
	if err != nil {
		return "", err
	}
	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 4096))
	if err != nil {
		return "", err
	}
	if res.StatusCode == http.StatusNotFound {
		return "", ErrNoWhoami
	}
	if res.StatusCode != http.StatusOK {
		return "", decodeError(PathWhoami, body, res.StatusCode)
	}
	return string(bytes.TrimSpace(body)), nil
}

// ErrNoWhoami is a hub built before PathWhoami existed.
var ErrNoWhoami = errors.New("the hub has no " + PathWhoami + "; it predates it")

// HealthDate reads the hub's clock from the Date header on its health
// response, for SPEC 26.4's clock skew check.
//
// The health endpoint because it needs no certificate: a node whose
// certificate has expired still wants to know whether its clock is why.
// The Date header rather than something in the body because it is
// already there on every response Go serves, and adding a timestamp to
// a health endpoint that a node compares against would be a protocol
// change for a second of precision nothing here needs — the things this
// decides, a job's window and a certificate's validity, turn on minutes.
func (c *Client) HealthDate(ctx context.Context) (time.Time, error) {
	client, err := c.client()
	if err != nil {
		return time.Time{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url(PathHealth), nil)
	if err != nil {
		return time.Time{}, err
	}
	res, err := client.Do(req)
	if err != nil {
		return time.Time{}, err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	raw := res.Header.Get("Date")
	if raw == "" {
		return time.Time{}, fmt.Errorf("the hub sent no Date header, so its clock cannot be read")
	}
	at, err := http.ParseTime(raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("the hub's Date header %q is not a time: %w", raw, err)
	}
	return at, nil
}

// Enrollment is what a node gets back when it asks to join.
type Enrollment struct {
	NodeID      string
	Fingerprint string
	// CertPEM and CAPEM are empty while the request is pending.
	CertPEM []byte
	CAPEM   []byte
	// PQCertPEM is the ML-DSA-87 certificate, when one was asked for and
	// the hub has the CA to issue it.
	PQCertPEM []byte
}

// Enroll submits a certificate request.
//
// It returns ErrPending, with the fingerprint filled in, while an
// operator has not decided. The fingerprint is what the operator
// compares out of band, so it is printed on the node as well as on the
// hub: comparing two things that came from the same place proves
// nothing.
func (c *Client) Enroll(ctx context.Context, key crypto.Signer, nodeID, token string) (*Enrollment, error) {
	csrDER, err := pki.NewNodeCSR(key, nodeID)
	if err != nil {
		return nil, err
	}
	csrPEM := pki.EncodeCSR(csrDER)
	fingerprint, err := pki.FingerprintKey(key.Public())
	if err != nil {
		return nil, err
	}

	// Over a connection that presents no certificate, whatever this client
	// holds. A node that has to enroll again is a node whose certificate
	// the hub no longer accepts -- revoked, or expired -- and the hub ends
	// a handshake that presents one: `enroll --force` failed with `tls: bad
	// certificate` on a revoked node, and the node's own log told the
	// operator to run it (issue 880). `/v1/enroll` is reachable without a
	// certificate (ServerConfig), so presenting one could only add a way
	// to be refused. The connection is closed afterwards rather than kept:
	// it is not one this client would use for anything else.
	enrolling := c.anonymous()
	defer enrolling.CloseIdleConnections()

	var res EnrollResponse
	status, err := enrolling.post(ctx, PathEnroll, EnrollRequest{CSR: string(csrPEM), Token: token}, &res)
	if err != nil {
		return nil, err
	}
	out := &Enrollment{NodeID: res.NodeID, Fingerprint: res.Fingerprint}
	if out.Fingerprint == "" {
		out.Fingerprint = fingerprint
	}
	if status == http.StatusAccepted || res.State == "pending" {
		return out, ErrPending
	}
	if res.Cert == "" {
		return out, fmt.Errorf("the hub accepted the request and sent no certificate")
	}
	out.CertPEM = []byte(res.Cert)
	out.CAPEM = []byte(res.CA)
	return out, nil
}

// Renew presents a new request on an authenticated connection. SPEC
// 7.4: no operator, no token. It is RenewPQ without an ML-DSA-87 key.
func (c *Client) Renew(ctx context.Context, key crypto.Signer, nodeID string) (*Enrollment, error) {
	return c.RenewPQ(ctx, key, nil, nodeID)
}

// RenewPQ is Renew that, when pq is not nil, also asks for an ML-DSA-87
// certificate for pq. The P-384 request names pq's key, which is how the
// hub knows the two belong to the same node (pki.NewNodeCSRBound,
// DIVERGENCE 5.804.3).
func (c *Client) RenewPQ(ctx context.Context, key, pq crypto.Signer, nodeID string) (*Enrollment, error) {
	// A client whose certificate comes from CertFiles has none until its
	// first request loads it, and a relay's renewal can be that first
	// request; asking for the HTTP client loads it.
	if _, err := c.client(); err != nil {
		return nil, err
	}
	if c.Cert == nil {
		return nil, fmt.Errorf("renewal needs the certificate being renewed")
	}
	req, err := renewRequest(key, pq, nodeID)
	if err != nil {
		return nil, err
	}
	var res EnrollResponse
	if _, err := c.post(ctx, PathEnrollRenew, req, &res); err != nil {
		return nil, err
	}
	if res.Cert == "" {
		return nil, fmt.Errorf("the hub renewed the certificate and sent none")
	}
	return &Enrollment{
		NodeID:      res.NodeID,
		Fingerprint: res.Fingerprint,
		CertPEM:     []byte(res.Cert),
		CAPEM:       []byte(res.CA),
		PQCertPEM:   []byte(res.CertMLDSA87),
	}, nil
}

func renewRequest(key, pq crypto.Signer, nodeID string) (EnrollRequest, error) {
	if pq == nil {
		csrDER, err := pki.NewNodeCSR(key, nodeID)
		return EnrollRequest{CSR: string(pki.EncodeCSR(csrDER))}, err
	}
	csrDER, err := pki.NewNodeCSRBound(key, nodeID, pq.Public())
	if err != nil {
		return EnrollRequest{}, err
	}
	pqDER, err := pki.NewNodeCSR(pq, nodeID)
	if err != nil {
		return EnrollRequest{}, err
	}
	return EnrollRequest{CSR: string(pki.EncodeCSR(csrDER)), CSRMLDSA87: string(pki.EncodeCSR(pqDER))}, nil
}

// Subscribe opens the long-lived stream and calls onMessage for every
// line until the context ends or the hub closes it.
//
// The stream is unterminated NDJSON by design (SPEC 6.2), so a clean
// end and a truncated one are the same thing at this level: the caller
// reconnects either way.
func (c *Client) Subscribe(ctx context.Context, req SubscribeRequest, onMessage func(Message) error) error {
	return c.SubscribeOpened(ctx, req, nil, onMessage)
}

// SubscribeOpened is Subscribe, calling opened once the hub has accepted
// the stream and before the first message is read.
//
// The moment exists only in here. A caller of Subscribe learns that the
// stream was up when its first message arrives, and a hub with nothing
// queued for the node sends nothing until the first ping, thirty seconds
// later by default (`hub_alive_interval`) -- so "after connecting",
// measured from the caller's side, was either a guess or half a minute
// late. The hub answers 200 only
// after it has authenticated the certificate, checked revocation and
// attached the node to the fleet, which is what "connected" means.
//
// opened runs on this goroutine, so the stream is not read while it
// runs: anything slow belongs in a goroutine it starts.
func (c *Client) SubscribeOpened(ctx context.Context, req SubscribeRequest, opened func(), onMessage func(Message) error) error {
	client, err := c.client()
	if err != nil {
		return err
	}
	raw, err := marshal(req)
	if err != nil {
		return err
	}
	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()
	httpReq, err := http.NewRequestWithContext(longLived(streamCtx), http.MethodPost, c.url(PathSubscribe), bytes.NewReader(raw))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	res, err := client.Do(httpReq)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		payload, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
		return decodeError(PathSubscribe, payload, res.StatusCode)
	}
	if opened != nil {
		opened()
	}

	// A stream that stops carrying traffic without closing -- a wedged
	// hub, a middlebox that stopped forwarding -- held this read for ever:
	// it had no deadline, so the node received no job until TCP gave up,
	// and with a peer whose kernel still answers, TCP never does. The hub
	// pings an idle stream and says how often, so SilentPings intervals
	// with no line at all end the stream and the caller reconnects
	// (DIVERGENCE 5.869). A hub that does not say has no deadline, as
	// before. The clock is stopped while onMessage runs, which is the
	// node's time and not the hub's.
	silence := silenceLimit(res.Header.Get(HeaderPingInterval))
	var silent atomic.Bool
	watchdog := time.AfterFunc(time.Hour, func() { silent.Store(true); cancelStream() })
	defer watchdog.Stop()
	if silence > 0 {
		watchdog.Reset(silence)
	} else {
		watchdog.Stop()
	}
	quiet := func(err error) error {
		if silent.Load() && ctx.Err() == nil {
			return fmt.Errorf("%w: nothing from the hub for %v, which pings every %v", ErrStreamSilent, silence, res.Header.Get(HeaderPingInterval))
		}
		return err
	}

	// Bytes are what silence is measured in, not lines: a job line near
	// MaxSubscribeLine can take longer than the limit to arrive, and the
	// hub cannot ping in the middle of one (DIVERGENCE 5.869.1).
	var body io.Reader = res.Body
	if silence > 0 {
		body = heardReader{r: res.Body, heard: func() { watchdog.Reset(silence) }}
	}
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 0, 64<<10), MaxSubscribeLine)
	for scanner.Scan() {
		if silence > 0 && !watchdog.Stop() {
			// It fired while this line arrived: the line wins, and the
			// stream's context is already cancelled, so the next read ends.
			return quiet(context.Canceled)
		}
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			if silence > 0 {
				watchdog.Reset(silence)
			}
			continue
		}
		var msg Message
		// UseNumber, not json.Unmarshal: a job's keyword arguments
		// land in a map[string]any, and the standard decoder turns
		// every number in one into a float64. SPEC 6.4 promises a
		// 64-bit integer survives the round trip, and 9007199254740993
		// came back as ...992. The node lifts these into the model
		// before a module sees them.
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.UseNumber()
		if err := dec.Decode(&msg); err != nil {
			return fmt.Errorf("the hub sent a line that is not a message: %w", err)
		}
		if err := onMessage(msg); err != nil {
			return err
		}
		if msg.Final {
			return nil
		}
		if silence > 0 {
			watchdog.Reset(silence)
		}
	}
	return quiet(scanner.Err())
}

// ErrStreamSilent is a subscribe stream ended because the hub sent nothing
// for SilentPings of its ping intervals.
var ErrStreamSilent = errors.New("the stream went silent")

// silenceLimit is how long a stream may say nothing, from the hub's
// HeaderPingInterval, or zero -- no limit -- when the hub did not send
// one or sent one that is not a positive duration.
func silenceLimit(header string) time.Duration {
	interval, err := time.ParseDuration(header)
	if err != nil || interval <= 0 {
		return 0
	}
	return max(SilentPings*interval, MinStreamSilence)
}

// Return posts one job return to the hub. SPEC 6.2: one request per
// return, idempotent by (jid, node_id, chunk), so a retry after a lost
// acknowledgement is safe.
func (c *Client) Return(ctx context.Context, ret any) error {
	_, err := c.post(ctx, PathReturn, ret, nil)
	return err
}

// AnchorEvidence reports this node's evidence head and answers with the
// hub's receipt. SPEC 25.7.
//
// A hub that holds a different head at the same number, or a higher one,
// answers 409 with CodeEvidenceConflict, which arrives here as a
// RefusedError carrying that code. A hub built before this endpoint
// existed answers 404, which arrives as a RefusedError with Status 404;
// the caller tells the two apart by code and status, not by wording.
func (c *Client) AnchorEvidence(ctx context.Context, req EvidenceAnchorRequest) (*EvidenceAnchorResponse, error) {
	var res EvidenceAnchorResponse
	if _, err := c.post(ctx, PathEvidenceAnchor, req, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// Submit asks the hub to run a job. The caller is an operator, and the
// hub decides who that is from the certificate on the connection.
func (c *Client) Submit(ctx context.Context, req SubmitRequest) (*SubmitResponse, error) {
	var res SubmitResponse
	if _, err := c.post(ctx, PathJobs, req, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// Runner calls a hub runner, per SPEC section 19.2.
func (c *Client) Runner(ctx context.Context, req RunnerRequest) (*RunnerResponse, error) {
	var res RunnerResponse
	if _, err := c.post(ctx, PathRunners, req, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// PublishMine sends what this node has computed, per SPEC 19.5.
//
// PUT, because a node is replacing its own entry rather than adding to
// a collection: the same reasoning that makes `/v1/grains` a PUT.
func (c *Client) PublishMine(ctx context.Context, req MineRequest) error {
	client, err := c.client()
	if err != nil {
		return err
	}
	raw, err := marshal(req)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPut, c.url(PathMine), bytes.NewReader(raw))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	res, err := client.Do(httpReq)
	if err != nil {
		return fmt.Errorf("%s: %w", PathMine, err)
	}
	defer res.Body.Close()
	payload, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if res.StatusCode >= 400 {
		return decodeError(PathMine, payload, res.StatusCode)
	}
	return nil
}

// FetchMine reads what other nodes published. The hub authorizes the
// caller as a `node:` principal.
func (c *Client) FetchMine(ctx context.Context, req MineGetRequest) (*MineGetResponse, error) {
	var res MineGetResponse
	if _, err := c.post(ctx, PathMineGet, req, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// JobStatus reads what has come back for a job so far.
func (c *Client) JobStatus(ctx context.Context, jid string) (*JobStatus, error) {
	client, err := c.client()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url(PathJob+jid), nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(res.Body, MaxRequestBody))
	if err != nil {
		return nil, err
	}
	if res.StatusCode >= 400 {
		return nil, decodeError(PathJob+jid, payload, res.StatusCode)
	}
	var out JobStatus
	if err := json.Unmarshal(payload, &out); err != nil {
		return nil, fmt.Errorf("the hub's answer for %s is not readable: %w", jid, err)
	}
	return &out, nil
}

// FileManifest is a subtree's contents on the hub, as JSON: the node
// decodes it with the fileserver's own type.
func (c *Client) FileManifest(ctx context.Context, env, prefix string) ([]byte, error) {
	path := PathFiles + url.PathEscape(env)
	if prefix != "" {
		path += "?prefix=" + url.QueryEscape(prefix)
	}
	body, _, _, err := c.get(ctx, path, "")
	return body, err
}

// FetchFile reads one file from the hub.
//
// etag is what the node already has, and an empty answer with
// notModified set means the cached copy is current. The digest the hub
// publishes comes back so that the node can check what it wrote.
func (c *Client) FetchFile(ctx context.Context, env, path, etag string) (body []byte, digest string, notModified bool, err error) {
	escaped := PathFiles + url.PathEscape(env)
	for _, segment := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		escaped += "/" + url.PathEscape(segment)
	}
	return c.get(ctx, escaped, etag)
}

func (c *Client) get(ctx context.Context, path, etag string) (body []byte, digest string, notModified bool, err error) {
	status := 0
	defer c.observe(path, time.Now(), &status)
	client, err := c.client()
	if err != nil {
		return nil, "", false, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url(path), nil)
	if err != nil {
		return nil, "", false, err
	}
	if etag != "" {
		req.Header.Set("If-None-Match", `"`+etag+`"`)
	}
	req.Header.Set("Accept-Encoding", "gzip")
	res, err := client.Do(req)
	if err != nil {
		return nil, "", false, fmt.Errorf("%s: %w", path, err)
	}
	defer res.Body.Close()
	status = res.StatusCode
	if res.StatusCode == http.StatusNotModified {
		return nil, res.Header.Get("X-Halostat-Hash"), true, nil
	}
	payload, err := io.ReadAll(io.LimitReader(res.Body, MaxRequestBody))
	if err != nil {
		return nil, "", false, fmt.Errorf("%s: %w", path, err)
	}
	if res.StatusCode >= 400 {
		return nil, "", false, decodeError(path, payload, res.StatusCode)
	}
	return payload, res.Header.Get("X-Halostat-Hash"), false, nil
}

// Pillar asks the hub to compile this node's pillar.
func (c *Client) Pillar(ctx context.Context, req PillarRequest) (*PillarResponse, error) {
	var res PillarResponse
	if _, err := c.post(ctx, PathPillar, req, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// ResumeJob asks the hub to pick up a batch it was part way through.
func (c *Client) ResumeJob(ctx context.Context, jid string) (*ResumeResponse, error) {
	var res ResumeResponse
	if _, err := c.post(ctx, PathJob+jid+"/resume", struct{}{}, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// SendEvent puts something on the hub's bus. The hub namespaces the
// tag under this node.
func (c *Client) SendEvent(ctx context.Context, req EventRequest) (*EventResponse, error) {
	var res EventResponse
	if _, err := c.post(ctx, PathEvent, req, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// FollowEvents streams the bus, calling onEvent for each record until
// the context ends. A non-following read returns when the log is
// exhausted.
func (c *Client) FollowEvents(ctx context.Context, tags []string, from string, follow bool, limit int, onEvent func(json.RawMessage) error) error {
	return c.FollowEventsOpened(ctx, tags, from, follow, limit, nil, onEvent)
}

// FollowEventsOpened is FollowEvents that also calls opened, when it is
// not nil, once the hub has accepted the stream. start is the hub's
// HeaderEventStart, empty from a hub that sends none.
func (c *Client) FollowEventsOpened(ctx context.Context, tags []string, from string, follow bool, limit int,
	opened func(start string), onEvent func(json.RawMessage) error) error {
	client, err := c.client()
	if err != nil {
		return err
	}
	query := url.Values{}
	for _, tag := range tags {
		query.Add("tag", tag)
	}
	if from != "" {
		query.Set("from", from)
	}
	if follow {
		query.Set("follow", "true")
	}
	if limit > 0 {
		query.Set("limit", strconv.Itoa(limit))
	}
	if follow {
		ctx = longLived(ctx)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url(PathEvents+"?"+query.Encode()), nil)
	if err != nil {
		return err
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		payload, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
		return decodeError(PathEvents, payload, res.StatusCode)
	}
	if opened != nil {
		opened(res.Header.Get(HeaderEventStart))
	}
	scanner := bufio.NewScanner(res.Body)
	scanner.Buffer(make([]byte, 0, 64<<10), MaxSubscribeLine)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		if err := onEvent(append(json.RawMessage(nil), line...)); err != nil {
			return err
		}
	}
	return scanner.Err()
}

// KillJob stops a job that has not finished.
func (c *Client) KillJob(ctx context.Context, jid string) (*KillResponse, error) {
	return c.KillJobFor(ctx, jid, nil)
}

// KillJobFor is KillJob for a caller acting for an operator, which the
// hub authorizes as well (issue 618). A nil delegation is KillJob.
func (c *Client) KillJobFor(ctx context.Context, jid string, onBehalfOf *Delegation) (*KillResponse, error) {
	var res KillResponse
	if _, err := c.post(ctx, PathJob+jid+"/kill", KillRequest{OnBehalfOf: onBehalfOf}, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// PushGrains sends a refreshed fact set to the hub.
func (c *Client) PushGrains(ctx context.Context, req GrainsRequest) error {
	client, err := c.client()
	if err != nil {
		return err
	}
	raw, err := marshal(req)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPut, c.url(PathGrains), bytes.NewReader(raw))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	res, err := client.Do(httpReq)
	if err != nil {
		return fmt.Errorf("%s: %w", PathGrains, err)
	}
	defer res.Body.Close()
	payload, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if res.StatusCode >= 400 {
		return decodeError(PathGrains, payload, res.StatusCode)
	}
	return nil
}

// Metrics reads the hub's Prometheus exposition.
//
// The body is text rather than JSON, so it is returned as it came: a
// caller that merges two expositions must not have this one reformatted
// on the way through.
func (c *Client) Metrics(ctx context.Context) (string, error) {
	status := 0
	defer c.observe(PathMetrics, time.Now(), &status)
	client, err := c.client()
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url(PathMetrics), nil)
	if err != nil {
		return "", err
	}
	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	status = res.StatusCode
	payload, err := io.ReadAll(io.LimitReader(res.Body, MaxMetricsBody))
	if err != nil {
		return "", err
	}
	if res.StatusCode != http.StatusOK {
		return "", decodeError(PathMetrics, payload, res.StatusCode)
	}
	return string(payload), nil
}

// RelayUpdate tells an upstream hub that a relay's fleet changed.
//
// Sent on a change rather than on a timer: a hub that learns about a
// new node a minute late is a hub that silently left it out of every
// job in that minute, and reported nothing, because it did not know the
// node was there.
func (c *Client) RelayUpdate(ctx context.Context, req RelayUpdate) error {
	client, err := c.client()
	if err != nil {
		return err
	}
	raw, err := marshal(req)
	if err != nil {
		return err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.url(PathRelay), bytes.NewReader(raw))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	res, err := client.Do(httpReq)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	payload, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if res.StatusCode != http.StatusOK {
		return decodeError(PathRelay, payload, res.StatusCode)
	}
	return nil
}

// heardReader calls heard whenever a read returns bytes.
type heardReader struct {
	r     io.Reader
	heard func()
}

func (h heardReader) Read(p []byte) (int, error) {
	n, err := h.r.Read(p)
	if n > 0 {
		h.heard()
	}
	return n, err
}
