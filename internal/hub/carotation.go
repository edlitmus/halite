package hub

import (
	"sync"
	"time"

	"github.com/halostat/halostat/internal/keystore"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/transport"
)

// How the reconcile loop paces the renewals a CA rotation asks for.
//
// A rotation makes every node in the estate renew, twice: once to learn
// the new CA, once to be issued by it. Asking them all in one tick would
// be every node in the estate renewing in the same second, against one
// hub. So the loop asks at most caRenewPerTick a tick -- at the default
// two-second tick, 1,500 a minute, about an hour for SPEC 30's 100,000 --
// and does not ask the same node again for caRenewRetry, so that a node
// whose renewal fails is asked again rather than at every tick.
const (
	caRenewPerTick = 50
	caRenewRetry   = 10 * time.Minute
)

type caRenew struct {
	mu    sync.Mutex
	asked map[string]time.Time
	// issuer caches pki.IssuerIDOfPEM by serial: the loop looks at every
	// record at every tick, and a certificate's issuer never changes.
	issuer map[string]string
	// fingerprints is set.Fingerprints() for set, the CASet ReloadCAs
	// returned last. It hands back the same pointer until the CA files
	// change, so a new pointer is the only time to work them out again.
	set          *pki.CASet
	fingerprints []string
}

func (c *caRenew) issuerOf(rec *keystore.Record) string {
	if id, ok := c.issuer[rec.Serial]; ok {
		return id
	}
	if c.issuer == nil {
		c.issuer = map[string]string{}
	}
	id := pki.IssuerIDOfPEM(rec.Cert)
	c.issuer[rec.Serial] = id
	return id
}

// behind reports whether rec's node holds something a rotation has moved
// past (keystore.Behind, which `keys rotate-ca` asks too).
func (c *caRenew) behind(rec *keystore.Record, set *pki.CASet) bool {
	if rec.State != keystore.Accepted || rec.Serial == "" {
		return false
	}
	if set != c.set {
		c.set, c.fingerprints = set, set.Fingerprints()
	}
	unsent, old := keystore.Behind(rec, set, c.fingerprints, c.issuerOf(rec))
	return unsent || old
}

// reconcileCAs reads the hub's CAs again and asks the connected nodes that
// are behind them to renew (transport.MsgRenew).
//
// It is the running hub's half of `keys rotate-ca`. The command changes
// the CA files under the key store's lock and exits; this finds the
// change at the next tick, tells OnCAChange, and from then on asks every
// node whose record says it holds the old bundle or an old certificate.
// A node that is not connected is asked when it is: its record is still
// behind at the tick after it subscribes.
func (s *Server) reconcileCAs(records []*keystore.Record) {
	if s.Authority == nil {
		return
	}
	set, changed, err := s.Authority.ReloadCAs()
	if err != nil {
		s.warn("reading the hub's CAs", "error", err.Error())
		return
	}
	if changed {
		phase := "none"
		if set.Rotation != nil {
			phase = set.Rotation.Phase
		}
		s.info("the hub's CAs have changed; nodes holding the old ones are asked to renew",
			"trusted", pki.Names(set.Trusted), "issuer", set.Issuer.Cert.Subject.CommonName, "rotation", phase)
		s.closeRetiredConns(set)
		if s.OnCAChange != nil {
			s.OnCAChange(set)
		}
	}
	alg, err := pki.AlgorithmOf(set.Issuer.Key)
	if err != nil {
		alg = ""
	}
	msg := transport.Message{T: transport.MsgRenew, Reason: "the hub's CAs have changed", KeyAlgorithm: string(alg)}

	s.caRenew.mu.Lock()
	defer s.caRenew.mu.Unlock()
	// A new phase is a new question, so whom the last one asked is
	// forgotten. Kept, it held back a node asked at `begin` from being
	// asked at a `switch` within caRenewRetry of it, and that node went
	// on holding the old CA's certificate until its own schedule came
	// round: the end-to-end test of a rotation found it, with the two
	// phases seconds apart.
	if changed {
		clear(s.caRenew.asked)
	}
	now := s.now()
	fleet := s.fleet()
	asked := 0
	for _, rec := range records {
		if asked >= caRenewPerTick {
			break
		}
		if !s.caRenew.behind(rec, set) {
			delete(s.caRenew.asked, rec.NodeID)
			continue
		}
		if at, ok := s.caRenew.asked[rec.NodeID]; ok && now.Sub(at) < caRenewRetry {
			continue
		}
		if !fleet.SendDirect(rec.NodeID, msg) {
			continue
		}
		if s.caRenew.asked == nil {
			s.caRenew.asked = map[string]time.Time{}
		}
		s.caRenew.asked[rec.NodeID] = now
		asked++
	}
	// The cache holds a serial for as long as some record holds it, and
	// is rebuilt when renewals have left it twice the size of the store.
	if len(s.caRenew.issuer) > 2*len(records)+caRenewPerTick {
		kept := make(map[string]string, len(records))
		for _, rec := range records {
			if id, ok := s.caRenew.issuer[rec.Serial]; ok {
				kept[rec.Serial] = id
			}
		}
		s.caRenew.issuer = kept
	}
}
