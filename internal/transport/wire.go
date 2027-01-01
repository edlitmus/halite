package transport

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// The limits of SPEC 6.5. Each is enforced before allocation, which is
// the whole point of having them: Salt's absence of these is why one
// malformed return can exhaust a master. // lexicon:allow
//
// Only the limits something enforces are here. SPEC 6.5 names one more,
// the decompression ratio, and it arrives with the endpoint that needs
// it. A constant that names a limit nothing applies reads like an
// assurance and is not one. The connection count is not a constant: it
// is configured, `max_node_connections`, and the hub holds its default
// (hub.DefaultMaxNodeConnections).
const (
	MaxRequestBody   = 64 << 20
	MaxSubscribeLine = 1 << 20
	MaxGrainsPayload = 1 << 20
	// MaxMetricsBody bounds a scrape. A registry is bounded at 512
	// series per family, so this is generous; it is here because a
	// client reading an unbounded body from a peer is a client that
	// can be made to run out of memory by that peer.
	MaxMetricsBody = 8 << 20
	// MaxEnrollBody bounds /v1/enroll, which anybody who can reach the
	// port may call: a CSR of at most keystore.MaxCSRBytes, escaped into
	// JSON, and a token. It had MaxRequestBody's 64 MiB, which let one
	// unauthenticated request hand the hub 64 MiB to parse and keep
	// (issue 321, M-06).
	MaxEnrollBody = 64 << 10
	// MaxReturnBody is SPEC 6.5's maximum single return payload, which
	// the hub enforces on /v1/return. SPEC's "then the node paginates
	// by chunk" is not built; a chunked return is refused. A node with
	// a larger return sends job.Return.Oversized in its place, measured
	// by EncodeBody (DIVERGENCE 5.629).
	MaxReturnBody = 16 << 20
	// MaxConcurrentStreams is SPEC 6.5's maximum concurrent HTTP/2
	// streams per node connection, which the hub advertises in its
	// SETTINGS frame. Without it the hub advertised net/http's own
	// default, 250. A Go client at the limit does not fail the next
	// request: it dials a second connection, and MaxConnsPerHost does
	// not stop it once the first is HTTP/2 (measured, DIVERGENCE 5.639)
	// -- so this bounds what one connection may hold, not what one node
	// may ask for. What a client may ask for is ShortRequestLimit, which
	// is the client's half of the same number (DIVERGENCE 5.665.3).
	MaxConcurrentStreams = 64
	HandshakeTimeout     = 10 * time.Second
	IdleStreamTimeout    = 90 * time.Second

	// HeaderPingInterval is how often the hub pings a subscribe stream,
	// as a Go duration, sent when it accepts the stream. The node takes
	// SilentPings of them with no line at all to mean the stream is dead
	// (DIVERGENCE 5.869). From the hub, because the hub's setting is the
	// one that decides it: a node that assumed its own figure would drop
	// every healthy stream of a hub set to ping less often.
	HeaderPingInterval = "X-Halostat-Ping-Interval"
	// SilentPings is how many ping intervals of silence end a stream.
	// Three, so that one ping held up behind a large message, or one
	// slow scheduling round on a loaded hub, does not.
	SilentPings = 3
	// MinStreamSilence is the least silence that ends a stream, whatever
	// the interval. A hub pinging every 20 ms -- the hub's own tests do --
	// would otherwise give 60 ms, which a loaded machine misses without
	// anything being wrong.
	MinStreamSilence = 5 * time.Second
)

// The endpoints of SPEC 6.2. Named so that the hub's routes and the
// node's requests cannot drift apart by a typo.
//
// Health, enroll, and subscribe are routed today. The rest are the
// remainder of phase 2 and are here as the one place the wire surface
// is written down; hub.Server.Handler is what says which exist.
const (
	PathHealth      = "/v1/health"
	PathEnroll      = "/v1/enroll"
	PathEnrollRenew = "/v1/enroll/renew"
	PathSubscribe   = "/v1/subscribe"
	PathReturn      = "/v1/return"
	PathEvent       = "/v1/event"
	PathPillar      = "/v1/pillar"
	PathFiles       = "/v1/files/"
	PathGrains      = "/v1/grains"
	PathJobs        = "/v1/jobs"
	PathEvents      = "/v1/events"
	PathMetrics     = "/v1/metrics"
	PathRelay       = "/v1/relay"
	PathJob         = "/v1/jobs/"
	PathMine        = "/v1/mine"
	PathMineGet     = "/v1/mine/get"
	PathRunners     = "/v1/runners"
	// PathWhoami answers an operator with the principal its certificate
	// is, and nothing else: halostat-api's readiness asks it, so that
	// "ready" means the hub accepts the API's certificate (issue 1241).
	PathWhoami = "/v1/whoami"
	// PathEvidenceAnchor is where a node reports its evidence head.
	// SPEC 25.7.
	PathEvidenceAnchor = "/v1/evidence/anchor"
)

// EnrollRequest is the body of a POST to /v1/enroll.
type EnrollRequest struct {
	// CSR is PEM. The node generates the key and keeps it.
	CSR string `json:"csr"`
	// CSRMLDSA87 is PEM: the node's ML-DSA-87 request, whose key CSR names
	// (pki.PQKeyURI). Sent by a node that holds an ML-DSA-87 key; a hub
	// without the ML-DSA-87 CA, or older than this field, ignores it
	// (issue 1209, DIVERGENCE 5.804.3).
	CSRMLDSA87 string `json:"csr_mldsa87,omitempty"`
	// Token is a bootstrap token secret, for the token mode of SPEC
	// 7.3. Empty in every other mode.
	Token string `json:"token,omitempty"`
}

// EnrollResponse is the answer.
//
// A pending request is a 202 with State pending, not an error: the node
// is expected to wait and ask again, and an operator has to look at it
// in between.
type EnrollResponse struct {
	NodeID string `json:"node_id"`
	State  string `json:"state"`
	// Cert and CA are PEM, present once the request is accepted.
	Cert string `json:"cert,omitempty"`
	CA   string `json:"ca,omitempty"`
	// CertMLDSA87 is PEM, the node's ML-DSA-87 certificate, when the request
	// carried CSRMLDSA87 and the hub has the ML-DSA-87 CA.
	CertMLDSA87 string `json:"cert_mldsa87,omitempty"`
	// Fingerprint is the public key digest an operator compares out of
	// band before accepting.
	Fingerprint string `json:"fingerprint,omitempty"`
	// Message is for a person, and never carries a secret.
	Message string `json:"message,omitempty"`
}

// Message is one line of the /v1/subscribe stream: SPEC 6.2's NDJSON,
// one JSON object per line, no trailing state, so a truncated stream is
// unambiguous.
type Message struct {
	T string `json:"t"`
	// Ping.
	Seq int64 `json:"seq,omitempty"`
	// Job.
	JID     string         `json:"jid,omitempty"`
	Fun     string         `json:"fun,omitempty"`
	Arg     []string       `json:"arg,omitempty"`
	Kwarg   map[string]any `json:"kwarg,omitempty"`
	Env     string         `json:"env,omitempty"`
	Ret     string         `json:"ret,omitempty"`
	Expires string         `json:"expires,omitempty"`
	Nonce   string         `json:"nonce,omitempty"`
	// TraceParent is the W3C trace context header's value, carried on a
	// job so that the node's spans join the hub's trace. SPEC 26.3.
	//
	// On the message rather than in a header because a job crosses the
	// subscribe stream, which is one long-lived HTTP response carrying
	// many messages: a header belongs to the stream and a trace belongs
	// to the job. An older node ignores it, which is the wire tolerance
	// 4.13 turned from an accident into a guarantee.
	TraceParent string `json:"traceparent,omitempty"`
	// Submitter and OnBehalfOf are who the hub says asked for this job.
	//
	// They exist for SPEC 25.7's node-side record, which is required to
	// hold a job's principal and could not: the hub has kept both on the
	// job record since the audit trail was written and has never told the
	// node either, so a node's own account of what it ran said only that
	// a hub had asked.
	//
	// Claimed rather than authenticated, and the evidence record spells
	// them that way. A node authenticates the hub and nothing else; a hub
	// that has been taken over can write whatever it likes here. What
	// they are worth is the comparison — the hub's job cache and the
	// node's chain hold the same two fields, and a disagreement is the
	// finding. An older node ignores them and an older hub sends neither,
	// which is the wire tolerance 4.13 turned from an accident into a
	// guarantee.
	Submitter  string `json:"submitter,omitempty"`
	OnBehalfOf string `json:"on_behalf_of,omitempty"`
	// Target and TargetKind are what the operator asked for, which a
	// node was never told either.
	//
	// They are here for SPEC 25.6: the signature covers the target, so a
	// node that cannot see it cannot check the signature at all. Having
	// them, it also checks that it matches the target itself -- without
	// that, a signature authorising a job for `web*` would be equally
	// good delivered to a database server, and "hub compromise must not
	// equal fleet compromise" would buy very little.
	Target     string `json:"target,omitempty"`
	TargetKind string `json:"target_kind,omitempty"`
	// Signature is SPEC 25.6's detached operator signature over the
	// job, base64 of ASN.1 DER. Empty on an unsigned job, which is every
	// job until an estate sets up a signer.
	Signature string `json:"signature,omitempty"`
	// Parallel is SPEC 9.6's `--parallel`: the operator says this job
	// may run alongside others. Outside the signature, so a node ignores
	// it on a signed job rather than let a hub loosen how one is run.
	// Absent from a hub older than the field, which is a serial job.
	Parallel bool `json:"parallel,omitempty"`
	// Event.
	Tag  string         `json:"tag,omitempty"`
	Data map[string]any `json:"data,omitempty"`
	// Node names which subordinate a relayed message is for. Empty on
	// a message to a directly connected node, which is every message
	// an ordinary node ever sees.
	Node string `json:"node,omitempty"`
	// Nodes names the subordinates a relayed job is for when there is
	// more than one, so that a relay is sent one message for all of its
	// nodes rather than one each: a relay is one stream, and a message
	// each filled its queue at 64 (DIVERGENCE 5.771). The relay fans it
	// out. Empty everywhere else, and never set together with Node.
	Nodes []string `json:"nodes,omitempty"`
	// Depth is how many relays the connection a relay-depth message is
	// sent on is behind, as the hub that accepted it worked it out.
	Depth int `json:"depth,omitempty"`
	// KeyAlgorithm is what a renew message asks the node's new key to be
	// (pki.KeyAlgorithm); empty keeps the algorithm of the key it has.
	KeyAlgorithm string `json:"key_algorithm,omitempty"`
	// Revoke, quiesce, drain.
	Reason string `json:"reason,omitempty"`
	Final  bool   `json:"final,omitempty"`
}

// The message types of SPEC 6.2.
const (
	MsgJob    = "job"
	MsgPing   = "ping"
	MsgEvent  = "event"
	MsgRevoke = "revoke"
	MsgReload = "reload"
	// MsgQuiesce and MsgDrain are not part of the protocol. No hub in
	// this tree has ever sent either, and SPEC 6.2 says there are none
	// (issue 782, DIVERGENCE 5.699.1); a hub quiesces a node through its
	// pillar (issue 780, DIVERGENCE 5.703). They are named because earlier drafts of SPEC
	// 6.2 listed both, so a peer built to one of those may send them, and a
	// fleet is upgraded one machine at a time: a node that receives one
	// says at warn and by name that it did nothing, and a relay passes
	// them down to that node rather than swallowing them. Deleting them
	// would turn that warning back into the info line about an unknown
	// type that 5.699 replaced, and leave a relayed node silent.
	MsgQuiesce = "quiesce"
	MsgDrain   = "drain"
	// MsgKill cancels a job a node has been given but has not
	// finished. SPEC 6.2 does not name it; without it `jobs kill` can
	// stop a job reaching the nodes it has not reached and can do
	// nothing about the ones it has, which is half a command.
	MsgKill = "kill"
	// MsgRelayDepth tells a relay how many relays it is behind. A hub
	// sends it first on a relay's stream, and the relay's own hub then
	// counts itself one deeper when a relay connects to it. Nothing
	// else could say it: a relay knows where its upstream is and not
	// how deep that upstream sits, so every relay subscribed at depth 0
	// and the limit never refused a third tier (DIVERGENCE 5.780).
	MsgRelayDepth = "relay_depth"
	// MsgRenew asks a node to renew its certificate now, whether or not it
	// is due: the hub's CAs have changed under a rotation (SPEC 7.5), and
	// the node holds a bundle or a certificate from before. Without it a
	// rotation waited for every node's next scheduled renewal, which is up
	// to half a certificate's life -- 45 days at the default -- for each
	// of the two steps. A node that does not know it says so at warn and
	// renews on its own schedule, which is late but not wrong. A relay
	// renews its own upstream identity and passes nothing down: the nodes
	// behind it hold its CA's certificates, not this hub's.
	MsgRenew = "renew"
)

// MaxRelayDepth is how many relays a connection may be behind by
// default. SPEC 5.3 names 2 and makes it a configured maximum.
const MaxRelayDepth = 2

// SubscribeRequest is the body a node opens the stream with: its
// initial state, per SPEC 6.2.
type SubscribeRequest struct {
	NodeID string `json:"node_id"`
	// Grains is the node's fact set, already encoded.
	//
	// Raw JSON rather than a map, because SPEC 6.4 requires that a
	// 64-bit integer grain survive the round trip and re-encoding
	// through map[string]any would put it through float64.
	Grains json.RawMessage `json:"grains,omitempty"`
	// Version is the node's build, so a hub can say what it is talking
	// to without asking.
	Version string `json:"version,omitempty"`

	// Relay marks a connection that proxies for other nodes rather
	// than being one. SPEC 5.3: a relay "presents itself upstream as a
	// single client", so the upstream hub sees one connection and
	// dispatches through it for every subordinate.
	Relay bool `json:"relay,omitempty"`
	// Subordinates are the nodes reachable through this relay, with
	// the grains each reported, so that targeting upstream works on a
	// relayed node exactly as on a directly connected one.
	//
	// A relay of this build sends none here and reports its nodes in
	// RelayUpdate parts instead: this request is one line, read under
	// MaxSubscribeLine, and a relay that reconnected holding 25,000 nodes
	// could not have opened its stream at all (DIVERGENCE 5.777). The
	// upstream still applies a list sent here, for a relay that has one.
	Subordinates []Subordinate `json:"subordinates,omitempty"`
	// Depth is how many relays this connection is already behind.
	// SPEC 5.3 caps it, because unbounded nesting is how syndic
	// estates become undebuggable.
	Depth int `json:"depth,omitempty"`
}

// Subordinate is one node behind a relay.
type Subordinate struct {
	NodeID string `json:"node_id"`
	// Grains is what the node reported, carried verbatim for the
	// reason SubscribeRequest.Grains is.
	Grains  json.RawMessage `json:"grains,omitempty"`
	Version string          `json:"version,omitempty"`
}

// RelayUpdate is a relay telling its upstream that its fleet changed,
// at POST /v1/relay.
//
// Sent when a subordinate connects or disconnects rather than on a
// timer: a hub that learns about a new node a minute late is a hub that
// silently missed it from a job in that minute.
//
// An update is a change, not the relay's whole list. It used to be the
// whole list, every node with its grains, sent again on every change and
// read under MaxGrainsPayload, which is one node's grains: 25,000 nodes
// behind a relay were about 5 MB, every update was refused, and the
// upstream never learned a relayed node existed (DIVERGENCE 5.777). A
// relay now sends the nodes that joined or reconnected and the nodes that
// left, in parts each under RelayUpdatePart.
type RelayUpdate struct {
	// Subordinates are nodes that joined, or reconnected and may carry new
	// grains. The upstream adds them to what it holds for the relay.
	Subordinates []Subordinate `json:"subordinates"`
	// Absent names nodes the relay still counts and cannot reach now: its
	// own nodes that have disconnected with their keys still accepted
	// there, and the nodes of its own relays that have gone. The upstream
	// matches them and reports them absent, as it does a node connected to
	// it directly that has gone. A relay said Left for these, and the
	// upstream forgot them, so a job matched without reporting them
	// (DIVERGENCE 5.808.2, 5.808.3).
	Absent []string `json:"absent,omitempty"`
	// Left names nodes that have gone from the relay altogether, their
	// keys no longer accepted there, so the upstream stops matching them.
	// A node that has only disconnected is Absent.
	Left []string `json:"left,omitempty"`
	// Reset begins the relay's list again: the upstream forgets every
	// node it held for the relay before applying this update. A relay
	// sets it on the first update of each upstream session, so whatever
	// the upstream believed from an earlier session cannot outlive it.
	Reset bool `json:"reset,omitempty"`
}

// RelayUpdatePart is the most a relay puts in one RelayUpdate before
// starting another, counted as the encoded size of its subordinates and
// names. MaxRelayUpdateBody is what the upstream reads, twice this, so
// that a part holding one node whose grains alone are near
// MaxSubscribeLine still arrives.
//
// RelayUpdateNodes bounds a part by count as well, because the upstream
// writes each node's record before it answers. On a Mac, an update of
// 5,630 simulated nodes took longer than the relay's 30 seconds, and the
// relay gave up on a part the upstream went on to apply (DIVERGENCE
// 5.777). A part of a thousand took about 11.5 s there, about one synced
// write a node, which leaves room under 30 s for a slower disk.
const (
	RelayUpdatePart    = 1 << 20
	MaxRelayUpdateBody = 2 << 20
	RelayUpdateNodes   = 1000
)

// SubmitRequest is an operator asking for a job, at POST /v1/jobs.
//
// It carries no principal: who is asking comes from the certificate on
// the connection, never from the body.
type SubmitRequest struct {
	Target     string         `json:"target"`
	TargetKind string         `json:"target_kind,omitempty"`
	Fun        string         `json:"fun"`
	Arg        []string       `json:"arg,omitempty"`
	Kwarg      map[string]any `json:"kwarg,omitempty"`
	Env        string         `json:"env,omitempty"`
	Test       bool           `json:"test,omitempty"`
	Offline    string         `json:"offline,omitempty"`
	// Parallel is `halostat-hub run --parallel`. SPEC 9.6.
	Parallel bool `json:"parallel,omitempty"`
	// OnBehalfOf is who asked the submitter to submit this, for the
	// audit record. The API fills it in with the operator it
	// authenticated.
	//
	// Recorded, never trusted: the hub authorizes the certificate on
	// the connection and nothing else. A body that could name its own
	// principal would be a body that could name any principal, which
	// is the whole reason identity comes from the certificate.
	OnBehalfOf string `json:"on_behalf_of,omitempty"`
	// TTLSeconds bounds how long the job may be run, per SPEC 6.3.
	TTLSeconds int `json:"ttl_seconds,omitempty"`

	// Batch is SPEC 9.3's `--batch`, as the operator wrote it: a count
	// or a percentage. The hub resolves it against the matched set,
	// because the operator does not know that number.
	Batch            string `json:"batch,omitempty"`
	BatchWaitSeconds int    `json:"batch_wait_seconds,omitempty"`
	BatchSafeLimit   int    `json:"batch_safe_limit,omitempty"`
	BatchTimeoutSecs int    `json:"batch_timeout_seconds,omitempty"`
	Subset           int    `json:"subset,omitempty"`

	// JID, ExpiresAt and Signature are SPEC 25.6's detached signing.
	//
	// The identifier is the caller's here, and only here. The signature
	// covers the jid, and the jid is assigned by the hub -- so a signer
	// that did not choose it would have to be handed one by the hub and
	// sign afterwards, which is a second round trip and a hub that gets
	// to pick what is about to be signed. The hub checks the identifier
	// is well formed, is not one it has already seen, and carries an
	// expiry that has not passed; an unsigned submission may not set
	// any of the three and is given a jid as before.
	JID string `json:"jid,omitempty"`
	// ExpiresAt is absolute and RFC 3339, for the same reason: a TTL is
	// resolved against the hub's clock, and the signature is over the
	// instant, not the interval.
	ExpiresAt string `json:"expires_at,omitempty"`
	Signature string `json:"signature,omitempty"`
}

// SubmitResponse is the hub's acknowledgement: the jid and who is
// expected to answer, so that a caller which disconnects can still find
// out what happened.
type SubmitResponse struct {
	JID   string   `json:"jid"`
	Nodes []string `json:"nodes"`
	// Batch is the resolved batch size, zero for an unbatched job. The
	// operator wrote `25%`; this is what that came to.
	Batch int `json:"batch,omitempty"`
	// Absent lists matched nodes that were not connected, by name. A
	// count would send an operator looking for which.
	Absent []string `json:"absent,omitempty"`
}

// RunnerRequest is an operator asking the hub to run one of its own
// functions, at POST /v1/runners. SPEC section 19.2.
//
// There is no target: a runner runs on the hub, and the fact that some
// runners then reach the fleet is the runner's business, not the
// caller's.
type RunnerRequest struct {
	Fun   string         `json:"fun"`
	Arg   []string       `json:"arg,omitempty"`
	Kwarg map[string]any `json:"kwarg,omitempty"`
	// Narrow is the scope of the person a caller acts for -- the targets
	// of their rules granting this runner -- which the hub applies as
	// well as the caller's own. It can only narrow, so the hub need not
	// trust it: the API sends its operator's, so that a runner called
	// through the API reaches what the operator may and not what the
	// API may (issue 321, M-56). Absent, the caller's scope alone; an
	// empty list, no node at all.
	Narrow *[]string `json:"narrow,omitempty"`
	// OnBehalfOf is the operator the caller acts for, which the hub
	// authorizes as well as the caller (issue 618). See Delegation.
	OnBehalfOf *Delegation `json:"on_behalf_of,omitempty"`
}

// Delegation is who a caller says it is acting for: the operator it
// authenticated, and the roles that operator's token was issued with.
//
// It exists because halostat-api calls the hub with its own certificate,
// and the hub had nothing else to judge. Narrow carried the operator's
// target scope for the runners that read nodes (M-56), and nothing
// carried it anywhere else: a runner that dispatches a job authorized
// the job as the API, a job list compared owners with the API's name,
// and a kill judged the API's grant. An operator narrowed to `web*`
// reached `db1` through all four (issue 618).
//
// Unlike Narrow, it is a claim and is not taken on trust. Its roles
// only ever narrow -- the hub authorizes the caller and the operator
// both, and either refusing refuses -- but the name decides whose jobs
// and orchestrations a caller sees and is written into the audit
// record, and a body that could name anyone could read as anyone. So
// the hub accepts it only from a certificate whose own role grants
// `act_for` the named principal, and refuses the call outright from
// anyone else rather than ignoring the field: ignoring it is the
// behaviour this replaced.
//
// The roles travel because the hub cannot work them out. An API
// account names roles of its own (SPEC 23.2) and a token freezes them
// at issue (23.6); the hub's bindings know neither. They are judged
// against the hub's policy, so a role the hub does not define grants
// nothing, which fails closed.
type Delegation struct {
	Principal string   `json:"principal"`
	Roles     []string `json:"roles,omitempty"`
}

// KillRequest is the body of POST /v1/jobs/{jid}/kill. Empty, or absent,
// for a direct caller; the API names the operator it acts for, and the
// hub then holds the kill to that operator's grant against the job's
// own target too (issue 618).
type KillRequest struct {
	OnBehalfOf *Delegation `json:"on_behalf_of,omitempty"`
}

// RunnerResponse is what the runner returned.
//
// Success is the runner's own verdict and is carried in a 200: a runner
// that ran and reported a failure has answered the question, and only a
// refusal or an unknown name is an HTTP error. A caller that treats any
// 200 as success would report `jobs.exit_success` on a failed job as a
// success, which is the opposite of what it was asked.
type RunnerResponse struct {
	JID     string `json:"jid"`
	Fun     string `json:"fun"`
	Success bool   `json:"success"`
	// Return is already-encoded JSON, for the reason job.Return.Return
	// is: a runner answers with the ordered map of the nine-type model,
	// and re-encoding that through encoding/json marshals the struct.
	Return     json.RawMessage `json:"return,omitempty"`
	Error      string          `json:"error,omitempty"`
	DurationMS int64           `json:"duration_ms,omitempty"`
}

// MinePublished is one function's data as a node publishes it.
type MinePublished struct {
	// Data is already-encoded JSON, so that the ordered model and a
	// 64-bit integer both survive the journey. SPEC 6.4.
	Data json.RawMessage `json:"data"`
	// AllowTgt restricts which nodes may read this entry. The
	// publisher decides, which is the point: a node publishing
	// something sensitive says who may see it, rather than trusting
	// every reader's policy to be right.
	AllowTgt     string `json:"allow_tgt,omitempty"`
	AllowTgtType string `json:"allow_tgt_type,omitempty"`
}

// MineRequest is PUT /v1/mine: a node publishing what it computed.
//
// The identity is the certificate's. A node publishes its own data and
// no other node's, which is what makes the mine worth believing.
type MineRequest struct {
	Functions map[string]MinePublished `json:"functions"`
	// Replace drops anything this node published before, which is what
	// a full `mine.update` means; without it the named functions are
	// merged, which is what `mine.send` of one value means.
	Replace bool `json:"replace,omitempty"`
}

// MineResponse acknowledges a publication.
type MineResponse struct {
	NodeID string `json:"node_id"`
}

// MineGetRequest is POST /v1/mine/get: one node reading what others
// published. It is the peer interface of SPEC 19.5, and the caller is
// a `node:` principal in the RBAC policy.
type MineGetRequest struct {
	Target     string `json:"target"`
	TargetKind string `json:"target_kind,omitempty"`
	Function   string `json:"function"`
}

// MineGetResponse is what the matched nodes published, by node.
type MineGetResponse struct {
	Data map[string]json.RawMessage `json:"data"`
}

// EvidenceAnchorRequest is POST /v1/evidence/anchor: a node reporting
// the head of its SPEC 25.7 chain so that the hub can keep it where the
// node cannot reach.
//
// NodeID is optional and is never what the hub records under. It is here
// so that a node which believes it is called something other than its
// certificate says is refused, as the subscribe stream refuses it,
// rather than having its head filed under a name it did not expect.
type EvidenceAnchorRequest struct {
	NodeID string `json:"node_id,omitempty"`
	Seq    uint64 `json:"seq"`
	Hash   string `json:"hash"`
	// Receipts names the signature halves, beyond P-384, that the node
	// can read in a receipt: ReceiptMLDSA87, or nothing. The hub adds an
	// ML-DSA-87 half only for a node that lists it (DIVERGENCE 5.805).
	//
	// The node says so rather than the hub assuming it because a node
	// built before 5.805 base64-decodes the whole signature, and a
	// second half makes that fail: every receipt would be refused, and
	// nothing filed, from the moment its hub made an ML-DSA CA -- which
	// is the hub's first start after an upgrade, and hubs are upgraded
	// first. It is not a downgrade a forger could use: what the node
	// *requires* is its own rule (nodeevidence.VerifyReceiptFrom), from
	// the CAs it holds, whatever it asked for.
	Receipts []string `json:"receipts,omitempty"`
}

// ReceiptMLDSA87 is the EvidenceAnchorRequest.Receipts entry for a node
// that reads a receipt's ML-DSA-87 half.
const ReceiptMLDSA87 = "ml-dsa-87"

// EvidenceAnchorResponse is the hub's receipt: the head it recorded, the
// identity it recorded it under, when, and a signature by the enrollment
// CA's key over nodeevidence.ReceiptPayload of those four.
type EvidenceAnchorResponse struct {
	NodeID    string `json:"node_id"`
	Seq       uint64 `json:"seq"`
	Hash      string `json:"hash"`
	Received  string `json:"received"`
	Signature string `json:"signature"`
}

// GrainsRequest is PUT /v1/grains: a node pushing a refreshed fact
// set, per SPEC 6.2. The identity is the certificate's.
type GrainsRequest struct {
	Grains json.RawMessage `json:"grains"`
	// Version is the node's build, so a hub can say what it is talking
	// to without asking.
	Version string `json:"version,omitempty"`
}

// KillResponse says what a kill reached.
type KillResponse struct {
	JID string `json:"jid"`
	// Told is the nodes that were sent the cancellation.
	Told []string `json:"told,omitempty"`
	// Unqueued is the nodes that had not received the job yet and now
	// never will.
	Unqueued []string `json:"unqueued,omitempty"`
}

// ResumeResponse is the answer to POST /v1/jobs/{jid}/resume.
type ResumeResponse struct {
	JID       string   `json:"jid"`
	Remaining []string `json:"remaining,omitempty"`
}

// JobStatus is the answer to GET /v1/jobs/{jid}.
type JobStatus struct {
	JID    string   `json:"jid"`
	Fun    string   `json:"fun"`
	Target string   `json:"target,omitempty"`
	State  string   `json:"state,omitempty"`
	Nodes  []string `json:"nodes,omitempty"`
	// Delivered is who the hub has attempted delivery to, which lags Nodes
	// while a batch is in flight. An attempt and not an arrival: a node
	// that was not connected when its turn came is counted, or a batch
	// would retry it for ever and never advance. Who actually received the
	// job is who has returned, and `Missing` is who has not. This was
	// documented as "who the job has reached", and read that way by anyone
	// looking at a job for a node that was down.
	Delivered []string          `json:"delivered,omitempty"`
	Missing   []string          `json:"missing,omitempty"`
	Returns   []json.RawMessage `json:"returns,omitempty"`
}

// PillarRequest is POST /v1/pillar: a node asking for its own pillar.
//
// The grains go up because the top file targets on them; the identity
// does not, because the certificate carries it.
type PillarRequest struct {
	NodeID string `json:"node_id,omitempty"`
	Env    string `json:"env,omitempty"`
	// AllEnvs asks for every environment's pillar, merged: the node has
	// no `pillarenv`, and Env is only the environment it runs in. A hub
	// older than the field ignores it and compiles Env alone, which is
	// what every node asked for before it. DIVERGENCE 5.288.
	AllEnvs bool            `json:"all_envs,omitempty"`
	Grains  json.RawMessage `json:"grains,omitempty"`
}

// PillarResponse is the compiled pillar, already encoded.
type PillarResponse struct {
	NodeID string          `json:"node_id"`
	Env    string          `json:"env"`
	SLS    []string        `json:"sls,omitempty"`
	Pillar json.RawMessage `json:"pillar"`
	// Secrets are the values the hub decrypted while compiling this
	// pillar, and the strings an external pillar source returned: the
	// values SPEC 26.1 has the redactor seeded with, and no others.
	//
	// A pointer so that absent and empty differ. Absent is a hub older
	// than this field, and the node then treats every pillar value as
	// secret, as it always did; empty is a hub that decrypted nothing.
	// Before DIVERGENCE 5.251 the node had no way to tell which values
	// had been encrypted, masked them all, and printed an IP address or
	// a host name as asterisks in every comment it appeared in.
	Secrets *[]string `json:"secrets,omitempty"`
}

// EventRequest is POST /v1/event: a node putting something on the
// hub's bus. The hub namespaces the tag under the node, so a node
// cannot forge an event that looks like the hub's own.
type EventRequest struct {
	Tag         string          `json:"tag"`
	Data        json.RawMessage `json:"data,omitempty"`
	Correlation string          `json:"correlation,omitempty"`
}

// EventResponse says where the record landed.
type EventResponse struct {
	Tag    string `json:"tag"`
	Offset string `json:"offset"`
}

// Error is the shape of every failure the control plane returns, so
// that a node can tell a refusal from a network fault without parsing
// prose.
type Error struct {
	Error string `json:"error"`
	// Code is a stable token: a hub's wording may improve, and a node's
	// behaviour must not change when it does.
	Code string `json:"code,omitempty"`
}

// The error codes a node acts on.
const (
	CodePending = "pending"
	// CodeNoPillar is a hub saying it compiles no pillar at all, as
	// distinct from one whose pillar failed to compile. A node may fall
	// back to its own roots for the first and must not for the second.
	CodeNoPillar = "no_pillar"
	// CodeNoFiles is a hub saying it serves no files at all: it has no
	// file_roots. It comes with a 503, and it is an answer, not the
	// outage a bare 503 from a load balancer means (issue 1297).
	CodeNoFiles   = "no_files"
	CodeRefused   = "refused"
	CodeMalformed = "malformed"
	CodeInternal  = "internal"
	// CodeSubscriberLag is SPEC 17.2's name for a subscriber asking to
	// resume the event bus from a position that has since been pruned.
	// Distinct from CodeMalformed on purpose: the offset was well
	// formed and this bus issued it, and what has gone is the data
	// behind it. A follower acts on the two differently -- one is a bug
	// in the follower, the other is a follower that was away too long.
	CodeSubscriberLag = "subscriber_lag"
	// CodeEvidenceConflict is a hub saying the head a node reported
	// contradicts the heads it recorded for that node: the chain was
	// rewritten, reset or rolled back. Not CodeRefused, because the
	// node is not being told it may not ask; it is being told that what
	// it said disagrees with what it said before.
	CodeEvidenceConflict = "evidence_conflict"
	// CodeRateLimited is a request refused because its sender is over
	// its rate. Nothing was recorded; a later request may succeed.
	CodeRateLimited = "rate_limited"
	// CodeHubFull is a subscribe refused because the hub already holds
	// `max_node_connections` streams (SPEC 6.5). It comes with a 503:
	// nothing about the node or its request was wrong, and the same
	// request succeeds once another node leaves.
	CodeHubFull = "hub_full"
)

// WriteJSON sends a value with the canonical settings of SPEC 6.4:
// HTML escaping off, because this is not a browser and a `&` in a
// command line should survive.
func WriteJSON(w http.ResponseWriter, status int, v any) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// WriteError sends a failure in the one shape.
func WriteError(w http.ResponseWriter, status int, code string, err error) {
	_ = WriteJSON(w, status, Error{Error: err.Error(), Code: code})
}

// ReadJSON decodes a request body under a limit, refusing anything
// after the first value so that a request cannot smuggle a second one.
func ReadJSON(w http.ResponseWriter, r *http.Request, limit int64, v any) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("the request body: %w", err)
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return fmt.Errorf("the request body carries more than one JSON value")
	}
	return nil
}

// PeerCert is the verified client certificate, for the renewal path
// that needs its serial.
func PeerCert(r *http.Request) (*x509.Certificate, error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil, fmt.Errorf("the request carries no client certificate")
	}
	return r.TLS.PeerCertificates[0], nil
}

// HeaderEventStart is where on the bus a hub began an event stream, as an
// offset. A follower that has seen no event yet resumes from it, where
// asking for `latest` again would skip what happened in between.
const HeaderEventStart = "Halostat-Event-Start"
