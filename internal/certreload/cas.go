package certreload

import (
	"bytes"
	"crypto/x509"
	"errors"
	"sync"
	"time"

	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/pki"
)

// CAs is a CA bundle read again from disk when it changes: the enrollment
// CAs a long-lived client verifies its hub against.
//
// The certificate a relay or the API presents upstream has been reloaded
// like this since 5.254, and the CA it checks the upstream against never
// was: both read ca.crt once, at startup. That was harmless while ca.crt
// never changed. A CA rotation changes it (SPEC 7.5) -- a relay renewing
// its upstream identity writes the new bundle into relay_pki_dir itself
// -- and a relay that went on with the CA it started with would refuse
// the upstream from the moment the upstream moved its serving
// certificate to the new CA, until somebody restarted it. DIVERGENCE
// 5.787.
//
// The same rules as Reloader: the disk is looked at no more often than
// Interval, a bundle that cannot be read or parsed leaves the previous
// one in place and is reported once, and a change is logged.
type CAs struct {
	path       string
	info, warn func(msg string, kv ...any)
	recheck    time.Duration
	now        func() time.Time

	mu          sync.Mutex
	checked     time.Time
	raw         []byte
	cas         []*x509.Certificate
	lastProblem string
}

// NewCAs reads the bundle at path, which must hold at least one CA
// certificate and nothing else.
func NewCAs(path string, info, warn func(string, ...any)) (*CAs, error) {
	c := &CAs{path: path, info: info, warn: warn, recheck: Interval}
	raw, cas, err := c.read()
	if err != nil {
		return nil, err
	}
	c.raw, c.cas, c.checked = raw, cas, c.clock()
	return c, nil
}

func (c *CAs) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *CAs) read() ([]byte, []*x509.Certificate, error) {
	// atomicfile.Read: ca.crt is replaced in place by AdoptCABundle,
	// and on Windows a plain read holds the file against that.
	raw, err := atomicfile.Read(c.path)
	if err != nil {
		return nil, nil, err
	}
	cas, err := pki.DecodeCerts(raw)
	if err == nil {
		err = pki.CheckCAs(cas)
	}
	if err != nil {
		return nil, nil, err
	}
	return raw, cas, nil
}

// Load is the bundle as it is on disk now, or as it last was when it
// could be read.
func (c *CAs) Load() []*x509.Certificate {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now := c.clock(); now.Sub(c.checked) < c.recheck {
		return c.cas
	} else {
		c.checked = now
	}
	raw, cas, err := c.read()
	if err != nil {
		if err.Error() != c.lastProblem {
			c.lastProblem = err.Error()
			if c.warn != nil {
				c.warn("the CA bundle on disk cannot be loaded; the previous one is still trusted",
					"ca", c.path, "error", err.Error())
			}
		}
		return c.cas
	}
	c.lastProblem = ""
	if bytes.Equal(raw, c.raw) {
		return c.cas
	}
	c.raw, c.cas = raw, cas
	if c.info != nil {
		c.info("the CA bundle changed on disk and is now trusted", "ca", c.path, "cas", pki.Names(cas))
	}
	return c.cas
}

// Pool is a file of certificates for verifying clients, read again when
// it changes: the metrics listener's `metrics_client_ca`.
//
// Parsed as x509.CertPool.AppendCertsFromPEM parses it, and not as CAs
// does, because this is the operator's file and was read that way before:
// it may hold any number of certificates, and a block that is not one is
// skipped rather than refused. Only reading it once is what changes. The
// file is documented as typically the node's own ca.crt, which a CA
// rotation rewrites (SPEC 7.5), and a scraper issued from the new CA was
// refused until the agent restarted (DIVERGENCE 5.787).
type Pool struct {
	path       string
	info, warn func(msg string, kv ...any)
	recheck    time.Duration

	mu          sync.Mutex
	checked     time.Time
	raw         []byte
	pool        *x509.CertPool
	lastProblem string
}

// NewPool reads the file at path, which must hold at least one
// certificate.
func NewPool(path string, info, warn func(string, ...any)) (*Pool, error) {
	p := &Pool{path: path, info: info, warn: warn, recheck: Interval}
	raw, pool, err := p.read()
	if err != nil {
		return nil, err
	}
	p.raw, p.pool, p.checked = raw, pool, time.Now()
	return p, nil
}

func (p *Pool) read() ([]byte, *x509.CertPool, error) {
	raw, err := atomicfile.Read(p.path)
	if err != nil {
		return nil, nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, nil, errors.New(p.path + " holds no certificate this can verify a client against")
	}
	return raw, pool, nil
}

// Load is the pool as the file is now, or as it last was when it could
// be read.
func (p *Pool) Load() *x509.CertPool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if now := time.Now(); now.Sub(p.checked) < p.recheck {
		return p.pool
	} else {
		p.checked = now
	}
	raw, pool, err := p.read()
	if err != nil {
		if err.Error() != p.lastProblem {
			p.lastProblem = err.Error()
			if p.warn != nil {
				p.warn("the client CA file on disk cannot be loaded; the previous one is still used",
					"ca", p.path, "error", err.Error())
			}
		}
		return p.pool
	}
	p.lastProblem = ""
	if bytes.Equal(raw, p.raw) {
		return p.pool
	}
	p.raw, p.pool = raw, pool
	if p.info != nil {
		p.info("the client CA file changed on disk and is now used", "ca", p.path)
	}
	return p.pool
}
