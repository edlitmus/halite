package hub

import (
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/policy"
)

// QueuedTTL is SPEC 9.5's default lifetime for a queued job.
//
// Longer than the ordinary fifteen minutes, because the point of
// queueing is to wait for a machine that is off; shorter than "until
// someone notices", because the hazard the section is explicit about is
// a node that comes back after two weeks and applies a two-week-old
// instruction.
const QueuedTTL = time.Hour

// DefaultQueueMaxTTL is queue_max_ttl's default: the longest a queued job
// may wait for its node. --ttl raises a queued job's lifetime past
// QueuedTTL deliberately, and nothing bounded how far, so a submitter
// could leave work to run on a node that returns weeks later -- the
// hazard SPEC 9.5 names -- including after their own access was taken
// away (finding 112 of the 2026-12-10 audit, DIVERGENCE 5.977; delivery
// is re-authorized since 5.934, and this bounds the rest). A week leaves
// room for a machine that is off over a long weekend and refuses SPEC
// 9.5's two-week example.
const DefaultQueueMaxTTL = 7 * 24 * time.Hour

// queueMaxTTL is QueueMaxTTL, or its default when unset.
func (s *Server) queueMaxTTL() time.Duration {
	if s.QueueMaxTTL > 0 {
		return s.QueueMaxTTL
	}
	return DefaultQueueMaxTTL
}

// deliverQueued gives a node the jobs it missed while it was away.
//
// Called when a node's stream opens. The spool is not a separate
// structure: a queued job records who it matched before delivery, so
// the nodes it has not reached are exactly `Remaining`, and that is
// already on disk for the batch machinery. Which jobs to look at comes from
// queueIndex, because looking among the most recent jobs missed a queued
// one as soon as enough others had run since (DIVERGENCE 5.500).
func (s *Server) deliverQueued(nodeID string) {
	s.deliverQueuedTo([]string{nodeID})
}

// deliverQueuedVia is deliverQueued for nodes behind a relay, when the
// relay's stream opens or it names them in an update.
//
// A job with the `queue` policy is spooled for a relayed node whose relay is
// down, since the hub remembers that relay's nodes and reports them absent
// (DIVERGENCE 5.808). Nothing else would deliver it: deliverQueued runs for
// the node whose stream opens, and a relayed node has no stream here, so the
// job would wait out its TTL and expire for a node that had been back since
// the relay was.
func (s *Server) deliverQueuedVia(nodes []string) {
	s.deliverQueuedTo(nodes)
}

// deliverQueuedTo gives each of nodes the jobs spooled for it, a job at a
// time: one read of the job's record, one message for every node it reaches
// (one per relay, through SendMany), and one write taking them all off its
// queue.
//
// It went a node at a time, and each node read the job's record twice and
// wrote it once, whole. On AWS a ping queued for the 50,000 nodes behind a
// middle relay, in a job that matched 100,000, was delivered at 16 nodes a
// second, 51 minutes for the lot (DIVERGENCE 5.808.2); the record was 4.2
// MB, so that was about 210 GB written to deliver one ping. Measured on a
// Mac, a delivery took 18 ms with 1,000 nodes in the job and 44 ms with
// 100,000 (5.808.4). A relay's update names up to RelayUpdateNodes nodes at
// once, and they are delivered together.
func (s *Server) deliverQueuedTo(nodes []string) {
	if s.Jobs == nil || len(nodes) == 0 {
		return
	}
	if err := s.queued.seed(s.Jobs); err != nil {
		s.warn("could not look for queued jobs", "nodes", len(nodes), "error", err.Error())
		return
	}
	// One delivery per node at a time. A relayed node's queue is looked at
	// both when its relay's stream opens and when the relay names it in an
	// update, which can run together; each reads the job, sends, and only
	// then takes the node off the job's queue, so two at once sent the job
	// twice. A node another delivery holds is left to it.
	var mine []string
	for _, node := range nodes {
		if s.queued.has(node) && s.queued.begin(node) {
			mine = append(mine, node)
		}
	}
	defer func() {
		for _, node := range mine {
			s.queued.end(node)
		}
	}()
	byJob := map[job.ID][]string{}
	for _, node := range mine {
		for _, id := range s.queued.candidates(node) {
			byJob[id] = append(byJob[id], node)
		}
	}
	// Oldest job first, which is the order a node would have had them in.
	ids := make([]job.ID, 0, len(byJob))
	for id := range byJob {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, k int) bool { return ids[i] < ids[k] })
	now := s.now()
	for _, id := range ids {
		s.deliverQueuedJob(id, byJob[id], now)
	}
}

// deliverQueuedJob is deliverQueuedTo for one job.
func (s *Server) deliverQueuedJob(id job.ID, nodes []string, now time.Time) {
	j, err := s.Jobs.Get(id)
	if err != nil || j.Offline != job.Queue {
		// Pruned, killed, or not queued at all: the hint was stale.
		for _, node := range nodes {
			s.queued.drop(node, id)
		}
		return
	}
	queued := make(map[string]bool, len(j.Queued))
	for _, node := range j.Queued {
		queued[node] = true
	}
	var due []string
	for _, node := range nodes {
		if queued[node] {
			due = append(due, node)
		} else {
			// Already delivered, or expired and cleared.
			s.queued.drop(node, id)
		}
	}
	if len(due) == 0 {
		return
	}
	if j.Expired(now) {
		// SPEC 9.5: a queued job that expires produces an event
		// and an audit record rather than silence. A node that
		// comes back to find nothing happened, and no reason why,
		// is the failure mode this exists to avoid.
		for _, node := range due {
			s.warn("a queued job expired before its node returned",
				"jid", string(j.JID), "node_id", node,
				"expired", j.Expires.UTC().Format(time.RFC3339))
			s.emit("halostat/job/"+string(j.JID)+"/expired", node, map[string]any{
				"jid": string(j.JID), "fun": j.Fun,
				"expires": j.Expires.UTC().Format(time.RFC3339),
				"reason":  "the node did not connect before the job expired",
			})
		}
		if err := s.dequeue(j.JID, due); err != nil {
			s.warn("could not clear an expired queue entry",
				"jid", string(j.JID), "nodes", len(due), "error", err.Error())
			return
		}
		for _, node := range due {
			s.queued.drop(node, j.JID)
		}
		return
	}
	if !s.queuedStillAuthorized(j, due) {
		return
	}
	// A node it could not be sent to stays queued, for the next time its
	// stream or its relay's opens.
	sent, _ := s.fleet().SendMany(due, messageFor(j))
	if len(sent) == 0 {
		return
	}
	// Through Update, not Put. A node can run the job and send its return
	// before this line, and the goroutine recording that return is editing
	// the same record. A whole-record Put here writes back the copy Get gave
	// us, which still has the return missing and, when the two land the
	// other way round, puts this very spool entry back -- so the node is
	// sent the job again the next time it connects.
	if err := s.dequeue(j.JID, sent); err != nil {
		s.warn("could not record a queued delivery",
			"jid", string(j.JID), "nodes", len(sent), "error", err.Error())
	} else {
		for _, node := range sent {
			s.queued.drop(node, j.JID)
		}
	}
	for _, node := range sent {
		s.info("delivered a queued job", "jid", string(j.JID), "node_id", node, "fun", j.Fun)
		s.emit("halostat/job/"+string(j.JID)+"/queued/"+node, node, map[string]any{
			"jid": string(j.JID), "fun": j.Fun,
		})
	}
}

// queuedStillAuthorized asks the policy again about a queued job before it
// is delivered, as resume does, and takes it off the queue of every node in
// due when the answer is no.
//
// A queued job was authorized once, when it was submitted, and delivered
// up to its TTL later -- a TTL its submitter chose -- with nobody asking
// again. A principal whose grant was withdrawn in the meantime still ran
// what it had queued, on every node it had queued it for, across hub
// restarts; resume refuses exactly that (finding 112 of the 2026-12-10
// audit, DIVERGENCE 5.934). A job with no recorded submitter cannot be
// asked about, and is refused.
func (s *Server) queuedStillAuthorized(j *job.Job, due []string) bool {
	reason := "the job records no submitter to authorize"
	if j.Submitter != "" {
		decision := s.Policy.Authorize(policy.Request{
			Principal:  j.Submitter,
			Target:     j.Target,
			TargetKind: j.TargetKind,
			Fun:        j.Fun,
			Arg:        j.Arg,
			Kwarg:      j.Kwarg,
			Test:       j.Test,
			Env:        j.Env,
		})
		s.countDecision(decision)
		if decision.Allowed {
			return true
		}
		reason = decision.Reason
	}
	for _, node := range due {
		s.warn("a queued job is no longer authorized, and was not delivered",
			"jid", string(j.JID), "node_id", node, "principal", j.Submitter, "reason", reason)
		s.emit("halostat/job/"+string(j.JID)+"/withdrawn", node, map[string]any{
			"jid": string(j.JID), "fun": j.Fun, "principal": j.Submitter, "reason": reason,
		})
	}
	if err := s.dequeue(j.JID, due); err != nil {
		s.warn("could not clear a withdrawn queue entry",
			"jid", string(j.JID), "nodes", len(due), "error", err.Error())
		return false
	}
	for _, node := range due {
		s.queued.drop(node, j.JID)
	}
	return false
}

// dequeue takes nodes off a job's queue in one write.
func (s *Server) dequeue(id job.ID, nodes []string) error {
	gone := make(map[string]bool, len(nodes))
	for _, node := range nodes {
		gone[node] = true
	}
	_, err := s.Jobs.Update(id, func(cur *job.Job) error {
		kept := cur.Queued[:0]
		for _, node := range cur.Queued {
			if !gone[node] {
				kept = append(kept, node)
			}
		}
		cur.Queued = kept
		return nil
	})
	return err
}

// queueIndex finds the jobs spooled for a node.
//
// deliverQueued used to take the node's queued jobs from the 200 most recent
// in the cache, on the comment's word that two hundred "covers a busy hub's hour
// many times over". A hub that runs a job every ten seconds runs 360 in an
// hour, and a job queued for an hour was then out of the window and never
// delivered, expired or reported. The window cannot be widened enough without
// walking the whole cache each time any node connects, which after a hub restart
// is every node at once.
//
// This is a hint and not the record: the job's own `Queued` list stays the
// truth, every candidate is read and checked before it is sent, and an entry
// that turns out stale (pruned, killed, already delivered) is dropped. It is
// filled once from the cache, on the first node to connect, and then by each
// job that is queued.
type queueIndex struct {
	mu sync.Mutex
	// seeding is held across the whole of seed, so that one caller reads
	// the cache and every other waits for it; see seed.
	seeding sync.Mutex
	seeded  bool
	// reads counts the times seed read the cache, for the test that says
	// it is once however many callers race to it.
	reads atomic.Int32
	by    map[string]map[job.ID]struct{}
	// busy is the nodes a delivery is running for; see deliverQueued.
	busy map[string]bool
}

// begin claims a node for one delivery, and reports false if another is
// running for it.
func (q *queueIndex) begin(node string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.busy[node] {
		return false
	}
	if q.busy == nil {
		q.busy = map[string]bool{}
	}
	q.busy[node] = true
	return true
}

func (q *queueIndex) end(node string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	delete(q.busy, node)
}

// has reports whether any job may be spooled for a node, without the
// copy candidates makes. An index not yet seeded answers true, since it
// cannot tell.
func (q *queueIndex) has(node string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return !q.seeded || len(q.by[node]) > 0
}

// seed fills the index from the cache, once. A failure is retried on the next
// connection rather than remembered.
//
// One caller at a time. It used to check seeded and then read, so every
// caller that arrived before the first read finished made its own: List
// decodes every job record, and on AWS a relay's reconnection sent 77 parts
// of its fleet update in eight seconds, each starting a delivery, and up to
// 54 of them read the 41 records of a 100,000-node estate (221 MB on disk)
// at once. The upstream went from 0.5 GB to 27.9 GB in seven seconds, and
// in RL9 the OOM killer took it (DIVERGENCE 5.808.8). The callers waiting
// here are background deliveries, and every one of them needs the index the
// first one fills, so waiting costs them nothing they would not have spent.
func (q *queueIndex) seed(jobs *job.Cache) error {
	q.seeding.Lock()
	defer q.seeding.Unlock()
	q.mu.Lock()
	done := q.seeded
	q.mu.Unlock()
	if done {
		return nil
	}
	q.reads.Add(1)
	// A record at a time, keeping only what is queued. It read the cache
	// with List, which decoded every record whole, node lists and all, and
	// held them together until the index was filled: about 0.5 GB for
	// RL9's 221 MB store (DIVERGENCE 5.808.16).
	if err := jobs.EachQueued(func(id job.ID, queued []string) {
		q.mu.Lock()
		q.addNodesLocked(id, queued)
		q.mu.Unlock()
	}); err != nil {
		return err
	}
	q.mu.Lock()
	q.seeded = true
	q.mu.Unlock()
	return nil
}

// add records the nodes a job is spooled for.
func (q *queueIndex) add(j *job.Job) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.addLocked(j)
}

func (q *queueIndex) addLocked(j *job.Job) { q.addNodesLocked(j.JID, j.Queued) }

func (q *queueIndex) addNodesLocked(id job.ID, nodes []string) {
	if q.by == nil {
		q.by = map[string]map[job.ID]struct{}{}
	}
	for _, node := range nodes {
		if q.by[node] == nil {
			q.by[node] = map[job.ID]struct{}{}
		}
		q.by[node][id] = struct{}{}
	}
}

// drop forgets one node's entry for a job.
func (q *queueIndex) drop(node string, id job.ID) {
	q.mu.Lock()
	defer q.mu.Unlock()
	delete(q.by[node], id)
}

// candidates are the jobs that may be spooled for a node, oldest first, which
// is the order they were asked for in.
func (q *queueIndex) candidates(node string) []job.ID {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]job.ID, 0, len(q.by[node]))
	for id := range q.by[node] {
		out = append(out, id)
	}
	sort.Slice(out, func(i, k int) bool { return out[i] < out[k] })
	return out
}
