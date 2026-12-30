package returner

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/halostat/halostat/internal/eventbus"
	"github.com/halostat/halostat/internal/fileperm"
	"github.com/halostat/halostat/internal/fips"
	"github.com/halostat/halostat/internal/job"
)

func init() {
	register("webhook", true, func(opts Options) (Returner, error) {
		if opts.URL == "" {
			return nil, fmt.Errorf("the webhook returner needs a url")
		}
		if !strings.HasPrefix(opts.URL, "https://") {
			// A return carries whatever a job printed. Sending that
			// over plaintext because someone typed http:// is not a
			// choice worth offering.
			return nil, fmt.Errorf("the webhook returner needs an https url; %q is not", opts.URL)
		}
		if opts.Secret == "" {
			return nil, fmt.Errorf("the webhook returner needs a secret to sign with")
		}
		if opts.Hash == "" {
			opts.Hash = HashSHA256
		}
		if _, err := hashFor(opts.Hash); err != nil {
			return nil, err
		}
		if opts.SpoolDir == "" {
			opts.SpoolDir = filepath.Join(opts.StateDir, "returner-spool")
		}
		if opts.MaxAttempts <= 0 {
			opts.MaxAttempts = 5
		}
		if opts.Timeout <= 0 {
			opts.Timeout = 30 * time.Second
		}
		if opts.SpoolMax <= 0 {
			opts.SpoolMax = 256 << 20
		}
		if err := fileperm.MkdirAll(opts.SpoolDir, 0o700); err != nil {
			return nil, err
		}
		client := &http.Client{Timeout: opts.Timeout, CheckRedirect: refuseRedirects, Transport: fips.Transport()}
		if opts.CAFile != "" {
			// An estate whose receiver holds a certificate from its own
			// CA needs a way to say so. Without one the only options
			// are a public certificate or skipping verification, and
			// the second is not on offer: this connection carries
			// whatever a job printed.
			pool, err := certPool(opts.CAFile)
			if err != nil {
				return nil, err
			}
			client.Transport = &http.Transport{
				TLSClientConfig: fips.Client(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}),
			}
		}
		return &webhookReturner{opts: opts, client: client}, nil
	})
}

// The headers a receiver verifies. The same three the API's own hook
// ingress reads, so an estate that has written a verifier for one has
// written it for the other.
const (
	SignatureHeader = "X-Halostat-Signature"
	TimestampHeader = "X-Halostat-Timestamp"
	NonceHeader     = "X-Halostat-Nonce"
)

// webhookReturner posts a return to an HTTP endpoint.
//
// SPEC 20.3 asks for three things together, and the third is what makes
// the other two worth having: HMAC body signing, retry with backoff,
// and a durable spool so a returner outage does not lose returns. A
// webhook returner without the spool loses exactly the returns from the
// incident that took the receiver down, which are the ones anybody
// wanted.
type webhookReturner struct {
	opts   Options
	client *http.Client

	mu       sync.Mutex
	spooled  int64
	measured bool
	// seq orders returns spooled inside one clock tick. See spool.
	seq uint64
}

func (r *webhookReturner) Name() string { return "webhook" }

func (r *webhookReturner) Return(ctx context.Context, ret *job.Return) error {
	raw, err := json.Marshal(ret)
	if err != nil {
		return err
	}
	return r.deliver(ctx, "return", raw)
}

func (r *webhookReturner) Event(ctx context.Context, e *eventbus.Event) error {
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return r.deliver(ctx, "event", raw)
}

// deliver posts once, retrying, and spools what it could not send.
func (r *webhookReturner) deliver(ctx context.Context, kind string, body []byte) error {
	// Anything already spooled goes first, so the receiver sees returns
	// in the order they happened rather than the new ones ahead of the
	// backlog.
	r.drain(ctx)

	if err := r.post(ctx, kind, body); err != nil {
		if spoolErr := r.spool(kind, body); spoolErr != nil {
			return fmt.Errorf("%s could not be sent (%w) and could not be spooled: %w",
				kind, err, spoolErr)
		}
		r.opts.logf("warn", "a return was spooled for later delivery",
			"url", r.opts.URL, "error", err.Error())
		return nil
	}
	return nil
}

// post sends one body, retrying with backoff.
//
// Only what is worth retrying: a 4xx other than 408 or 429 means the
// receiver understood and refused, and sending it again forever is how
// a spool fills a disk with a request nobody will ever accept.
func (r *webhookReturner) post(ctx context.Context, kind string, body []byte) error {
	var lastErr error
	for attempt := 1; attempt <= r.opts.MaxAttempts; attempt++ {
		if attempt > 1 {
			// 1s, 2s, 4s, 8s. Bounded, because a returner that waits
			// ten minutes is holding whatever called it.
			wait := time.Duration(1<<(attempt-2)) * time.Second
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
		}
		retryable, err := r.postOnce(ctx, kind, body)
		if err == nil {
			return nil
		}
		lastErr = err
		if !retryable {
			return err
		}
	}
	return fmt.Errorf("after %d attempts: %w", r.opts.MaxAttempts, lastErr)
}

func (r *webhookReturner) postOnce(ctx context.Context, kind string, body []byte) (retryable bool, err error) {
	stamp := r.opts.now().UTC().Format(time.RFC3339)
	nonce := digestOf(append([]byte(stamp), body...))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.opts.URL, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Halostat-Kind", kind)
	req.Header.Set(TimestampHeader, stamp)
	req.Header.Set(NonceHeader, nonce)
	// Over the timestamp and the raw bytes together, so a captured
	// signature cannot be replayed with a fresh timestamp.
	signature, err := SignatureValue(r.opts.Hash, r.opts.Secret, stamp, body)
	if err != nil {
		return false, err
	}
	req.Header.Set(SignatureHeader, signature)
	if r.opts.NodeID != "" {
		req.Header.Set("X-Halostat-Node", printableASCII(r.opts.NodeID))
	}

	res, err := r.client.Do(req)
	if err != nil {
		return true, err
	}
	defer res.Body.Close()
	if res.StatusCode >= 200 && res.StatusCode < 300 {
		return false, nil
	}
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		// Not retried: the receiver will say the same thing again, and the
		// return goes to the spool with this reason in the log.
		return false, fmt.Errorf("%s answered %d, a redirect, which the webhook returner "+
			"does not follow: set url to where the receiver actually is", r.opts.URL, res.StatusCode)
	}
	worthRetrying := res.StatusCode >= 500 ||
		res.StatusCode == http.StatusRequestTimeout ||
		res.StatusCode == http.StatusTooManyRequests
	return worthRetrying, fmt.Errorf("%s answered %d", r.opts.URL, res.StatusCode)
}

// refuseRedirects keeps every delivery at the configured URL.
//
// net/http's default follows up to ten redirects. A 307 or 308 resends the
// POST, body and signature headers included, to wherever Location says:
// another origin, or plain http, past the https the constructor insists
// on. A 301, 302 or 303 turns it into a GET with no body, and a 2xx to
// that counted as delivered, so the return was lost and nothing said so
// (GHSA-3h7q-c9jf-rw88, DIVERGENCE 5.686). ErrUseLastResponse hands the
// redirect back to postOnce as an answer, and nothing is sent to Location.
func refuseRedirects(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// The hashes returner_webhook_hash names.
const (
	HashSHA256 = "sha256"
	HashSHA384 = "sha384"
)

func hashFor(name string) (func() hash.Hash, error) {
	switch name {
	case "", HashSHA256:
		return sha256.New, nil
	case HashSHA384:
		return sha512.New384, nil
	}
	return nil, fmt.Errorf("returner_webhook_hash is %q; it must be %s or %s",
		name, HashSHA256, HashSHA384)
}

// Sign is the HMAC-SHA-256 over the timestamp and the body, in hex.
//
// Exported because a receiver written in this tree — a test, a bridge —
// must verify with the same function that signed, and two
// implementations of a signature are one implementation and one bug.
// It is what the default hash puts on the wire, byte for byte, and what
// it has put there since the returner existed.
func Sign(secret, stamp string, body []byte) string {
	return hexMAC(sha256.New, secret, stamp, body)
}

// SignatureValue is what goes in X-Halostat-Signature for the named hash.
//
// sha256 is the bare hex it always was, so a receiver that works today
// keeps working with no change. Any other hash is written `<name>=<hex>`,
// the way GitHub writes `sha256=`, so the value says what verifies it and
// a receiver is not left to guess from the length. A prefix and not a
// second header because a receiver that reads only X-Halostat-Signature and
// compares it to a bare digest refuses a prefixed value outright, where an
// extra header it never reads would leave it comparing a SHA-384 digest
// to a SHA-256 one and calling every delivery forged with no hint why.
// The API's hook ingress already strips a leading `sha256=`; it does not
// verify any other hash (DIVERGENCE 5.985).
//
// A receiver should pin the hash it expects rather than take the prefix
// as an instruction. The secret is the same for both, so the prefix gives
// an attacker nothing to forge, but a receiver that accepts either is a
// receiver that did not decide.
func SignatureValue(hashName, secret, stamp string, body []byte) (string, error) {
	newHash, err := hashFor(hashName)
	if err != nil {
		return "", err
	}
	digest := hexMAC(newHash, secret, stamp, body)
	if hashName == "" || hashName == HashSHA256 {
		return digest, nil
	}
	return hashName + "=" + digest, nil
}

func hexMAC(newHash func() hash.Hash, secret, stamp string, body []byte) string {
	mac := hmac.New(newHash, []byte(secret))
	mac.Write([]byte(stamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

// spool writes one undelivered body to disk.
//
// The name carries the time, a sequence and a digest, so the drain reads
// them in the order they were spooled — even when the clock is too
// coarse to tell two of them apart — and a repeat of the same body does
// not make a second file.
func (r *webhookReturner) spool(kind string, body []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.measure(); err != nil {
		return err
	}
	if r.spooled+int64(len(body)) > r.opts.SpoolMax {
		// Refused rather than making room by deleting the oldest. A
		// spool that silently discards is the failure this exists to
		// prevent, and a full disk on a node is worse than a gap the
		// operator was told about.
		return fmt.Errorf("the spool is full at %d bytes; %s discarded", r.spooled, kind)
	}
	// The timestamp orders the spool and the sequence breaks its ties.
	//
	// The name used to be the nanosecond timestamp alone, on the
	// reasoning that two returns cannot be spooled in the same
	// nanosecond. They can: `time.Now` is only as fine as the platform's
	// clock, and on Windows that is about half a millisecond, so three
	// returns spooled in a loop shared one timestamp. Sorting then fell
	// through to the content digest, which is an arbitrary order, and
	// the backlog went upstream as 3, 2, 1 -- against the oldest-first
	// guarantee this spool exists to provide. CI found it; no machine
	// this project is developed on has a coarse enough clock to.
	//
	// The sequence resets when the process does, which the timestamp
	// covers: a restart takes longer than a tick.
	r.seq++
	name := fmt.Sprintf("%019d-%09d-%s-%s.json",
		r.opts.now().UTC().UnixNano(), r.seq, kind, digestOf(body))
	path := filepath.Join(r.opts.SpoolDir, name)
	if err := fileperm.WriteFile(path, body, 0o600); err != nil {
		return err
	}
	r.spooled += int64(len(body))
	return nil
}

// measure sums the spool once, so that every spool write does not read
// the directory.
func (r *webhookReturner) measure() error {
	if r.measured {
		return nil
	}
	entries, err := os.ReadDir(r.opts.SpoolDir)
	if err != nil {
		return err
	}
	var total int64
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		total += info.Size()
	}
	r.spooled, r.measured = total, true
	return nil
}

// drain sends what is spooled, oldest first, and stops at the first
// failure so the order is kept.
func (r *webhookReturner) drain(ctx context.Context) {
	entries, err := os.ReadDir(r.opts.SpoolDir)
	if err != nil || len(entries) == 0 {
		return
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	// The name begins with a zero-padded nanosecond timestamp and then
	// a zero-padded sequence, so a string sort is chronological and
	// total. Names written before the sequence existed carry the same
	// 19-digit timestamp and sort with them.
	sort.Strings(names)

	for _, name := range names {
		path := filepath.Join(r.opts.SpoolDir, name)
		body, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			continue
		}
		kind := "return"
		if parts := strings.Split(name, "-"); len(parts) > 1 {
			kind = parts[1]
		}
		// One attempt each while draining: the backlog is drained on
		// the next return anyway, and retrying every spooled item with
		// full backoff would hold the caller for minutes.
		if retryable, err := r.postOnce(ctx, kind, body); err != nil {
			if !retryable {
				// The receiver understood and refused. Keeping it
				// forever would block every later return behind it.
				r.opts.logf("warn", "a spooled return was refused and discarded",
					"file", name, "error", err.Error())
				r.remove(path, int64(len(body)))
			}
			return
		}
		r.remove(path, int64(len(body)))
	}
}

func (r *webhookReturner) remove(path string, size int64) {
	if err := os.Remove(path); err != nil {
		return
	}
	r.mu.Lock()
	r.spooled -= size
	if r.spooled < 0 {
		r.spooled = 0
	}
	r.mu.Unlock()
}

// Spooled reports how many undelivered bodies are waiting.
func (r *webhookReturner) Spooled() int {
	entries, err := os.ReadDir(r.opts.SpoolDir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			n++
		}
	}
	return n
}

func (r *webhookReturner) Close() error {
	r.client.CloseIdleConnections()
	return nil
}

// certPool reads a CA bundle.
func certPool(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s holds no certificate", path)
	}
	return pool, nil
}
