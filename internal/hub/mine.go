package hub

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/fileperm"
	"github.com/halostat/halostat/internal/pillar"
	"github.com/halostat/halostat/internal/target"
	"github.com/halostat/halostat/internal/transport"
	"github.com/halostat/halostat/internal/value"
)

// MineEntry is one function's published data for one node.
type MineEntry struct {
	// Data is the return of the mine function, already encoded, for the
	// reason job.Return.Return is: the ordered model does not survive a
	// round trip through the standard encoder.
	Data json.RawMessage `json:"data"`
	// Updated is when the node last published it, which is what makes a
	// stale entry visible rather than indistinguishable from a fresh
	// one.
	Updated time.Time `json:"updated"`
	// AllowTgt restricts which nodes may read this entry, as the node
	// that published it asked. SPEC 19.5.
	//
	// Declared by the publisher rather than by the reader: a node
	// publishing its database credentials decides who may see them, and
	// a policy on the hub is the second gate rather than the only one.
	AllowTgt  string `json:"allow_tgt,omitempty"`
	AllowKind string `json:"allow_tgt_type,omitempty"`
}

// MineData is everything one node has published.
type MineData struct {
	NodeID    string                `json:"node_id"`
	Functions map[string]*MineEntry `json:"functions,omitempty"`
	Updated   time.Time             `json:"updated"`
}

// MineStore keeps what nodes publish.
//
// On the hub rather than passed between nodes: a node asking another
// node directly is a second authorization surface and a second network
// path, and SPEC 5.1 has nodes connect outward only.
type MineStore struct {
	dir string
	Now func() time.Time
	// mu makes a read-modify-write of one node's file one step. `Update` and
	// `Delete` of a function read the file, change it and write it back, and
	// two of them for the same node interleaved, so each wrote back a file
	// that lacked the other's change. One lock for the store and not one per
	// node: the writes are small, rare and per node, and a map of locks is
	// more machinery than that is worth.
	mu sync.Mutex
}

var errNoMineStore = errors.New("this hub keeps no mine")

// ErrNoMineData is returned for a node that has published nothing.
var ErrNoMineData = errors.New("no mine data for that node")

// OpenMineStore prepares the store.
func OpenMineStore(dir string) (*MineStore, error) {
	if dir == "" {
		return nil, fmt.Errorf("the mine needs a directory")
	}
	if err := fileperm.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating the mine: %w", err)
	}
	return &MineStore{dir: dir}, nil
}

func (m *MineStore) now() time.Time {
	if m != nil && m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// path refuses a node ID that is not one, so that a name cannot become
// a path.
func (m *MineStore) path(nodeID string) (string, error) {
	if m == nil || m.dir == "" {
		return "", errNoMineStore
	}
	if nodeID == "" || strings.ContainsAny(nodeID, `/\`) || nodeID == "." || nodeID == ".." {
		return "", fmt.Errorf("%q is not a node identifier", nodeID)
	}
	return filepath.Join(m.dir, nodeID+".json"), nil
}

// Get reads one node's published data.
func (m *MineStore) Get(nodeID string) (*MineData, error) {
	path, err := m.path(nodeID)
	if err != nil {
		return nil, err
	}
	raw, err := atomicfile.Read(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%s: %w", nodeID, ErrNoMineData)
	}
	if err != nil {
		return nil, err
	}
	var data MineData
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, fmt.Errorf("the mine entry for %s is unreadable: %w", nodeID, err)
	}
	return &data, nil
}

// Put replaces what a node has published.
//
// Replaces rather than merges: what a node publishes is the whole of
// what it publishes, and a function removed from `mine_functions`
// should stop being served rather than linger for ever.
func (m *MineStore) Put(data *MineData) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.put(data)
}

// put is Put for a caller already holding the lock.
func (m *MineStore) put(data *MineData) error {
	path, err := m.path(data.NodeID)
	if err != nil {
		return err
	}
	now := m.now()
	data.Updated = now
	// Every entry carries its own timestamp, because a node that
	// republishes one function should not make the other look fresh.
	// A replacing publication arrives with none set, and an entry
	// whose age reads as the year zero is a stale answer nobody can
	// spot.
	for _, entry := range data.Functions {
		if entry.Updated.IsZero() {
			entry.Updated = now
		}
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	if len(raw) > maxMineFile {
		return fmt.Errorf("%w: %s's mine data would be %d bytes, and a node's mine holds at most %d; "+
			"publish less, or delete what is no longer read", errMineTooLarge, data.NodeID, len(raw), maxMineFile)
	}
	return writeAtomic(path, raw, 0o600)
}

// maxMineFile bounds one node's published mine data, as it is stored.
//
// Update merges, so a node publishing a new function name each time grew
// its file on the hub without end, and every mine.get that matched the
// node read and decoded all of it (finding 111 of the 2026-12-10 audit,
// DIVERGENCE 5.943). A request is bounded on the wire; what accumulates
// across requests was not. Sixteen times a grains payload is far more
// than a mine anybody reads holds.
const maxMineFile = 16 * transport.MaxGrainsPayload

// errMineTooLarge is a publication refused by maxMineFile.
var errMineTooLarge = errors.New("mine data too large")

// Update merges one function's data into what a node has published,
// which is what `mine.send` does for a single value.
func (m *MineStore) Update(nodeID string, functions map[string]*MineEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	data, err := m.Get(nodeID)
	if errors.Is(err, ErrNoMineData) {
		data = &MineData{NodeID: nodeID, Functions: map[string]*MineEntry{}}
	} else if err != nil {
		return err
	}
	if data.Functions == nil {
		data.Functions = map[string]*MineEntry{}
	}
	for name, entry := range functions {
		entry.Updated = m.now()
		data.Functions[name] = entry
	}
	return m.put(data)
}

// Delete drops one function, or the whole node when no function is
// named.
func (m *MineStore) Delete(nodeID, function string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if function == "" {
		path, err := m.path(nodeID)
		if err != nil {
			return err
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	data, err := m.Get(nodeID)
	if errors.Is(err, ErrNoMineData) {
		return nil
	}
	if err != nil {
		return err
	}
	delete(data.Functions, function)
	return m.put(data)
}

// Nodes lists every node with published data, in ID order.
func (m *MineStore) Nodes() ([]string, error) {
	if m == nil || m.dir == "" {
		return nil, errNoMineStore
	}
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		out = append(out, strings.TrimSuffix(e.Name(), ".json"))
	}
	sort.Strings(out)
	return out, nil
}

// mine is the store, or an empty one that reports it keeps nothing
// rather than silently answering with nothing.
func (s *Server) mine() *MineStore {
	s.mineOnce.Do(func() {
		if s.Mine == nil {
			s.Mine = &MineStore{}
		}
	})
	return s.Mine
}

// minePublish is PUT /v1/mine: a node publishing what it has computed.
//
// The identity is the certificate's. A node may publish only its own
// data, which is the whole reason the mine is worth having: a load
// balancer's state reads the backend list and has to be able to believe
// the backends said it.
func (s *Server) minePublish(w http.ResponseWriter, r *http.Request, nodeID string) {
	var req transport.MineRequest
	if err := transport.ReadJSON(w, r, transport.MaxGrainsPayload, &req); err != nil {
		transport.WriteError(w, http.StatusBadRequest, transport.CodeMalformed, err)
		return
	}
	if s.Mine == nil {
		transport.WriteError(w, http.StatusServiceUnavailable, transport.CodeInternal,
			errNoMineStore)
		return
	}

	functions := map[string]*MineEntry{}
	for name, published := range req.Functions {
		functions[name] = &MineEntry{
			Data:      published.Data,
			AllowTgt:  published.AllowTgt,
			AllowKind: published.AllowTgtType,
		}
	}

	var err error
	if req.Replace {
		err = s.mine().Put(&MineData{NodeID: nodeID, Functions: functions})
	} else {
		err = s.mine().Update(nodeID, functions)
	}
	if errors.Is(err, errMineTooLarge) {
		transport.WriteError(w, http.StatusRequestEntityTooLarge, transport.CodeRefused, err)
		return
	}
	if err != nil {
		transport.WriteError(w, http.StatusInternalServerError, transport.CodeInternal, err)
		return
	}
	s.info("mine updated", "node_id", nodeID, "functions", len(functions), "replace", req.Replace)
	s.emit("halostat/mine/"+nodeID+"/update", nodeID, map[string]any{
		"functions": int64(len(functions)),
	})
	transport.WriteJSON(w, http.StatusOK, transport.MineResponse{NodeID: nodeID})
}

// mineFetch is POST /v1/mine/get: one node reading what others
// published.
//
// This is the peer interface of SPEC 19.5, and it is deny-by-default:
// the calling node is a `node:` principal in the RBAC policy, and the
// mine function it asks for is the function that grant names. Salt
// expresses the same thing in a separate `peer` configuration dialect,
// which is a second place to get authorization wrong.
func (s *Server) mineFetch(w http.ResponseWriter, r *http.Request, nodeID string) {
	var req transport.MineGetRequest
	if err := transport.ReadJSON(w, r, transport.MaxRequestBody, &req); err != nil {
		transport.WriteError(w, http.StatusBadRequest, transport.CodeMalformed, err)
		return
	}
	if req.Function == "" {
		transport.WriteError(w, http.StatusBadRequest, transport.CodeMalformed,
			fmt.Errorf("a mine read names the function it wants"))
		return
	}
	principal := "node:" + nodeID
	decision := s.Policy.Authorize(
		policyRequestFor(principal, req.Function, req.Target, req.TargetKind, nil, nil, false))
	s.countDecision(decision)
	if !decision.Allowed {
		s.warn("mine read refused by policy",
			"principal", principal, "target", req.Target, "fun", req.Function,
			"reason", decision.Reason)
		transport.WriteError(w, http.StatusForbidden, transport.CodeRefused,
			fmt.Errorf("%s", decision.Reason))
		return
	}
	s.info("mine read authorized",
		"principal", principal, "target", req.Target, "fun", req.Function,
		"role", decision.Role, "rule", decision.RuleIndex)

	out, err := s.MineGet(nodeID, req.Target, req.TargetKind, req.Function)
	if errors.Is(err, errReaderTargetsPillar) {
		s.warn("mine read refused: a node's target reads pillar",
			"principal", principal, "target", req.Target, "fun", req.Function)
		transport.WriteError(w, http.StatusForbidden, transport.CodeRefused, err)
		return
	}
	if err != nil {
		transport.WriteError(w, http.StatusBadRequest, transport.CodeMalformed, err)
		return
	}
	transport.WriteJSON(w, http.StatusOK, transport.MineGetResponse{Data: out})
}

// MineGet collects one function's data from every node matching the
// target that permits the reader to see it.
func (s *Server) MineGet(reader, tgt, kind, function string) (map[string]json.RawMessage, error) {
	matcher, err := target.Compile(kindOrGlob(kind), tgt, s.nodegroups())
	if err != nil {
		return nil, err
	}
	if reader != "" {
		if err := readerMayTarget(matcher); err != nil {
			return nil, err
		}
	}
	// A pillar term reads each publisher's compiled pillar, by the same
	// loader dispatch uses and with the same refusal: a publisher whose
	// pillar will not compile has no answer, and an empty pillar
	// standing in for it puts it inside every `not I@...` -- the mine of
	// the one host the expression was written to leave out. Skipping it
	// is the other wrong answer: a load balancer's backend list quietly
	// short of a backend. See targetPillar, and DIVERGENCE 5.204 for the
	// dispatch half of this.
	loader, err := s.targetPillar(matcher, "")
	if err != nil {
		return nil, err
	}
	nodes, err := s.mine().Nodes()
	if err != nil {
		return nil, err
	}
	// Only a publisher a job could reach now: one whose key is accepted,
	// or one a relay speaks for, as targetableAmong decides for a job. A
	// mine entry outlives its node's key, so a revoked node's
	// `network.ip_addrs` stayed in every load balancer's backend list
	// built from the mine until somebody cleared it by hand (finding 47
	// of the 2026-12-10 audit, DIVERGENCE 5.917). The entry is kept, not
	// deleted: a node accepted again is served again.
	if s.Authority != nil && s.Authority.Store != nil {
		if nodes, err = s.targetableAmong(nodes); err != nil {
			return nil, err
		}
	}

	out := map[string]json.RawMessage{}
	// The reader's pillar, compiled at most once for this read however
	// many entries' allow_tgt ask about it: a reader is one node, and a
	// read across a hundred publishers that each restrict by pillar would
	// otherwise render its pillar tree a hundred times.
	readerPillar := &pillarOnce{}
	var undecided []string
	var undecidedWhy error
	for _, id := range nodes {
		node, err := s.nodes().Matchable(id)
		if err != nil {
			s.warn("skipping a node whose cached data is unreadable",
				"node_id", id, "error", err.Error())
			continue
		}
		var failed error
		if loader != nil {
			node.LoadPillar = loader(id, node, &failed)
		}
		hit := matcher.Match(node)
		if failed != nil {
			s.warn("a pillar target cannot be decided for a node whose pillar will not compile",
				"node_id", id, "error", failed.Error())
			undecided = append(undecided, id)
			undecidedWhy = failed
			continue
		}
		if !hit {
			continue
		}
		data, err := s.mine().Get(id)
		if err != nil {
			continue
		}
		entry, ok := data.Functions[function]
		if !ok {
			continue
		}
		allowed, err := s.mineAllows(entry, reader, readerPillar)
		if err != nil {
			s.warn("a mine entry's allow_tgt could not be decided for this reader, so it is withheld",
				"node_id", id, "function", function, "error", err.Error())
			continue
		}
		if !allowed {
			continue
		}
		out[id] = entry.Data
	}
	if len(undecided) > 0 {
		sort.Strings(undecided)
		return nil, fmt.Errorf(
			"target %q reads pillar, and the hub could not compile the pillar of %d "+
				"publishing node(s) (%s), so whether it matches them is unknown: %w",
			matcher.Expr(), len(undecided), strings.Join(undecided, ", "), undecidedWhy)
	}
	return out, nil
}

// mineAllows applies the publisher's own restriction on who may read.
//
// An empty reader is the hub asking on an operator's behalf, which
// `allow_tgt` does not restrict: it names which *nodes* may read, and
// an operator is already through the policy.
//
// A pillar term reads the reader's compiled pillar. It used to read an
// empty one, which failed open under `not`: an entry published with
// `not I@role:web` was readable by every web host. A reader whose pillar
// will not compile gets an error, which the caller treats as a refusal:
// the restriction exists to withhold, so "unknown" withholds.
func (s *Server) mineAllows(entry *MineEntry, reader string, readerPillar *pillarOnce) (bool, error) {
	if entry.AllowTgt == "" || reader == "" {
		return true, nil
	}
	matcher, err := target.Compile(kindOrGlob(entry.AllowKind), entry.AllowTgt, s.nodegroups())
	if err != nil {
		return false, err
	}
	trusted := s.trustedGrains()
	if err := allowTgtIsDecidable(matcher, trusted); err != nil {
		return false, err
	}
	loader, err := s.targetPillar(matcher, "")
	if err != nil {
		return false, err
	}
	node, err := s.nodes().Matchable(reader)
	if err != nil {
		return false, err
	}
	node.Grains = trustedSubset(node.Grains, trusted)
	var failed error
	if loader != nil {
		load := loader(reader, node, &readerPillar.err)
		node.LoadPillar = func() *value.Map {
			if !readerPillar.done {
				readerPillar.done = true
				readerPillar.pillar = load()
			}
			failed = readerPillar.err
			return readerPillar.pillar
		}
	}
	hit := matcher.Match(node)
	if failed != nil {
		return false, failed
	}
	return hit, nil
}

// trustedGrains is the hub's pillar_trusted_grains, or SPEC 12.4's
// default when it names none.
func (s *Server) trustedGrains() []string {
	if s.Pillar != nil && len(s.Pillar.TrustedGrains) > 0 {
		return s.Pillar.TrustedGrains
	}
	return pillar.TrustedGrains
}

// trustedSubset is grains with only the trusted names kept.
func trustedSubset(grains *value.Map, trusted []string) *value.Map {
	out := value.NewMap(len(trusted))
	if grains == nil {
		return out
	}
	for _, name := range trusted {
		if v, ok := grains.Get(name); ok {
			out.Set(name, v)
		}
	}
	return out
}

// allowTgtIsDecidable refuses an allow_tgt that reads what the reading
// node reports about itself, which the reader controls.
//
// allow_tgt was matched against all of the reader's grains. A node can
// report any grain it likes, so `allow_tgt: G@role:db` let any node that
// claimed `role: db` read what a database host published for its peers
// (finding 46 of the 2026-12-10 audit, DIVERGENCE 5.923). It is judged
// now as a pillar top expression is (SPEC 12.4): the node ID, pillar the
// hub compiles, and the trusted grains alone, so a term on any other
// grain, or on an address, cannot be decided -- and an undecided
// restriction withholds the entry, which is what mineAllows' caller does
// with an error.
func allowTgtIsDecidable(matcher *target.Matcher, trusted []string) error {
	isTrusted := map[string]bool{}
	for _, g := range trusted {
		isTrusted[g] = true
	}
	for _, term := range matcher.Terms() {
		switch term.Kind {
		case target.Glob, target.List, target.Regex, target.Pillar, target.PillarRegex:
		case target.Grain, target.GrainRegex:
			if !isTrusted[term.Key] {
				return fmt.Errorf("allow_tgt %q reads the grain %s, which the reading node reports itself and "+
					"pillar_trusted_grains does not name", matcher.Expr(), term.Key)
			}
		case target.Subnet:
			return fmt.Errorf("allow_tgt %q reads an address, which the reading node reports itself", matcher.Expr())
		default:
			return fmt.Errorf("allow_tgt %q uses a term of kind %s, which is not known to be safe to judge a reader by",
				matcher.Expr(), term.Kind)
		}
	}
	return nil
}

// errReaderTargetsPillar is a node's mine read refused for what its
// target reads, which mineFetch answers as a refusal rather than as a
// malformed request: the expression is well formed, and the node may not
// ask it.
var errReaderTargetsPillar = errors.New("a node's mine read may not target on pillar")

// readerMayTarget refuses a target a node chose for its own mine read
// when any leaf of it -- nodegroups expanded, either side of `not` --
// reads pillar.
//
// A pillar term is evaluated against each publisher's compiled pillar,
// and whether that publisher's entry comes back is the term's answer.
// So `I@db_password:h*` asked "does db1's password start with h", and
// the reply said: a node with the ordinary grant to read a mine function
// across the estate could recover any publisher's pillar a prefix at a
// time. That is W2 in THREAT-MODEL.md: SPEC 12.1 gives a node no way to
// obtain another node's pillar, and this was one. The policy
// could not stop it, because a rule's `*` target covers every kind.
// DIVERGENCE 5.824.
//
// Refused rather than evaluated against something else: an empty pillar
// puts every publisher inside `not I@...`, which is a wrong answer
// rather than none, and the reader's own pillar is not what the
// expression names. Grain terms stay: grains are what each node reports
// about itself, not something the hub keeps from other nodes, and SPEC 8
// matches on them knowing that. The operator's
// read (`mine.get` as a runner, reader "") is unchanged here; whether an
// operator without a pillar grant should be able to target pillar is a
// separate question (the same audit's finding 18).
func readerMayTarget(matcher *target.Matcher) error {
	for _, term := range matcher.Terms() {
		if term.Kind == target.Pillar || term.Kind == target.PillarRegex {
			return fmt.Errorf("%w: %q has a %s term; target by node ID or grain", errReaderTargetsPillar, matcher.Expr(), term.Kind)
		}
	}
	return nil
}

// pillarOnce is one node's pillar, compiled the first time it is asked
// for and remembered, failure included, for the rest of one request.
type pillarOnce struct {
	done   bool
	pillar *value.Map
	err    error
}

// kindOrGlob reads a target kind flag, defaulting to a glob.
func kindOrGlob(flag string) target.Kind {
	kind, ok := target.KindFromFlag(flag)
	if !ok {
		return target.Glob
	}
	return kind
}
