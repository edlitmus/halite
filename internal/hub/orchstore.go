package hub

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/fileperm"
	"github.com/halostat/halostat/internal/job"
)

// OrchRun is one orchestration, as SPEC 19.1 requires it to be kept: a
// first-class object with a jid, a step-by-step timeline, and per-step
// per-node results.
//
// Salt keeps an orchestration only as the return of the runner that ran
// it, so "which step failed, on which node, and what had already
// happened" is a question its own output cannot answer once the
// terminal is closed. This is why `orch resume` is possible here and
// not there.
type OrchRun struct {
	JID       job.ID   `json:"jid"`
	SLS       []string `json:"sls,omitempty"`
	Env       string   `json:"env,omitempty"`
	Principal string   `json:"principal,omitempty"`
	// OnBehalfOf is the operator Principal ran it for, when Principal
	// is a caller acting for one (the API), and empty otherwise. Only
	// written from a delegation the hub accepted. Who may see the run is
	// the two together (runVisible); a record from before it existed has
	// none, and is seen by its principal acting for nobody, as it was.
	OnBehalfOf string `json:"on_behalf_of,omitempty"`
	// ResumedFrom names the step a resumed run picked up at, and the
	// run it picked up from.
	ResumedFrom string `json:"resumed_from,omitempty"`
	ResumedOf   job.ID `json:"resumed_of,omitempty"`
	// Test is a run under --test: every step's result is a prediction,
	// and nothing it records happened. A resume reads it, because
	// carrying a predicted step forward into a real run tells the steps
	// after it that something was done which was not. DIVERGENCE 5.197.
	Test bool `json:"test,omitempty"`
	// PillarDigest identifies the pillar override the run compiled
	// with, so a resume can be held to the same one: "none" for a run
	// with no override, the SHA-256 of its canonical JSON otherwise, and
	// empty only in a record written before this field existed. A digest
	// rather than the override, because an override can carry what pillar
	// carries, and this record is what `orch show` reads -- which never
	// prints this field. DIVERGENCE 5.201.
	PillarDigest string `json:"pillar_digest,omitempty"`
	// PlanDigest identifies the signed plan the run was given (issue
	// 765), by the SHA-256 of its bytes, and is empty for an unsigned
	// run.
	PlanDigest string `json:"plan_digest,omitempty"`

	Started    time.Time   `json:"started"`
	DurationMS int64       `json:"duration_ms"`
	State      string      `json:"state"`
	Steps      []*OrchStep `json:"steps,omitempty"`
}

// The states an orchestration reports.
const (
	OrchRunning  = "running"
	OrchComplete = "complete"
	OrchFailed   = "failed"
	// OrchInterrupted is a run whose hub stopped before it finished, set
	// when the next hub starts. It resumes like a failed one.
	OrchInterrupted = "interrupted"
)

// OrchStep is one step's outcome.
type OrchStep struct {
	// ID is the step as written in the SLS, which is what
	// `orch resume --from` names.
	ID  string `json:"id"`
	Fun string `json:"fun"`
	SLS string `json:"sls,omitempty"`
	// Order is the position in the run, which is the compiler's
	// ordering rather than the file's.
	Order int `json:"order"`

	Result  *bool           `json:"result"`
	Comment string          `json:"comment,omitempty"`
	Skipped bool            `json:"skipped,omitempty"`
	Changes json.RawMessage `json:"changes,omitempty"`

	Started    time.Time `json:"started"`
	DurationMS int64     `json:"duration_ms"`

	// JID and Nodes name the fleet job this step dispatched, for a step
	// that dispatched one.
	JID   string   `json:"job_jid,omitempty"`
	Nodes []string `json:"nodes,omitempty"`
	// Returns is the per-node result of that job, already encoded.
	Returns map[string]json.RawMessage `json:"returns,omitempty"`
	// Failed names the nodes that returned a failure, so a timeline can
	// be read without decoding every return.
	Failed []string `json:"failed,omitempty"`
	// Missing names the nodes that never answered, which is a different
	// thing from a failure and calls for a different response.
	Missing []string `json:"missing,omitempty"`
	// Pending is a step that had dispatched its job, named by JID, and
	// had no outcome when the record was written: the run is still
	// waiting on it, or the hub stopped while it was. A resume past it
	// reads the job record to find out which, rather than run it again
	// or assume it ran. DIVERGENCE 5.707.
	Pending bool `json:"pending,omitempty"`
	// Signed is a step that sent, or was about to send, its plan's signed
	// job (issue 765). Kept in the pending record too, so a run stopped
	// mid-step still says which job was signed.
	Signed bool `json:"signed,omitempty"`
}

// Succeeded reports the step's own verdict.
func (s *OrchStep) Succeeded() bool { return s.Result == nil || *s.Result }

// OrchStore keeps the runs on disk.
//
// A separate store rather than the job cache: a job has one function
// and a set of respondents, and an orchestration has a sequence of
// steps each with its own. Writing one as the other loses the sequence,
// which is the part that makes resuming possible.
type OrchStore struct {
	dir string
	Now func() time.Time
}

// ErrNoOrchRun is returned for a jid this hub has no record of.
var ErrNoOrchRun = errors.New("no such orchestration")

var errNoOrchStore = errors.New("this hub keeps no orchestration records")

// OpenOrchStore prepares the store.
func OpenOrchStore(dir string) (*OrchStore, error) {
	if dir == "" {
		return nil, fmt.Errorf("the orchestration store needs a directory")
	}
	if err := fileperm.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating the orchestration store: %w", err)
	}
	return &OrchStore{dir: dir}, nil
}

// path refuses a jid that is not one, so that a record name cannot
// become a path.
func (c *OrchStore) path(id job.ID) (string, error) {
	if c == nil || c.dir == "" {
		return "", errNoOrchStore
	}
	if !id.Valid() {
		return "", fmt.Errorf("%q is not a job identifier", string(id))
	}
	return filepath.Join(c.dir, string(id)+".json"), nil
}

// Put writes a run, replacing any earlier version of it.
func (c *OrchStore) Put(run *OrchRun) error {
	path, err := c.path(run.JID)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(run)
	if err != nil {
		return fmt.Errorf("encoding orchestration %s: %w", run.JID, err)
	}
	return writeAtomic(path, raw, 0o600)
}

// Get reads one run.
func (c *OrchStore) Get(id job.ID) (*OrchRun, error) {
	path, err := c.path(id)
	if err != nil {
		return nil, err
	}
	raw, err := atomicfile.Read(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%s: %w", id, ErrNoOrchRun)
	}
	if err != nil {
		return nil, err
	}
	var run OrchRun
	if err := json.Unmarshal(raw, &run); err != nil {
		return nil, fmt.Errorf("the record for %s is unreadable: %w", id, err)
	}
	return &run, nil
}

// MarkInterrupted sets every run still `running` to `interrupted` and
// returns them. It is for a hub starting: no run of this process exists
// yet, so one left running belongs to a hub that stopped. Its steps are
// kept as they were, a step still out on the fleet included, which is what
// a resume reads.
func (c *OrchStore) MarkInterrupted(now time.Time) ([]*OrchRun, error) {
	runs, _, err := c.List(0)
	if err != nil {
		return nil, err
	}
	var marked []*OrchRun
	for _, run := range runs {
		if run.State != OrchRunning {
			continue
		}
		run.State = OrchInterrupted
		run.DurationMS = now.Sub(run.Started).Milliseconds()
		if err := c.Put(run); err != nil {
			return marked, err
		}
		marked = append(marked, run)
	}
	return marked, nil
}

// OrchUnreadable is a record the store holds and could not read.
type OrchUnreadable struct {
	JID job.ID
	Err error
}

// List returns the most recent runs, newest first, and the records among
// them that could not be read.
//
// The comment on the loop said an unreadable record "must not be silently
// dropped" and the code `continue`d past it without a word, so a truncated or
// corrupt record simply was not in the listing: an operator looking for a run
// the hub had written was told there was no such run (DIVERGENCE 5.526). The
// rest still list, because one bad file must not hide the others; the bad
// ones come back beside them, named, for the caller to say so.
//
// An unreadable record counts against `limit` like a readable one, because it
// is one of the most recent records and a listing that skipped it would reach
// further back than the caller asked.
func (c *OrchStore) List(limit int) ([]*OrchRun, []OrchUnreadable, error) {
	if c == nil || c.dir == "" {
		return nil, nil, errNoOrchStore
	}
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return nil, nil, err
	}
	var ids []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		ids = append(ids, strings.TrimSuffix(e.Name(), ".json"))
	}
	// The jid is a timestamp, so lexical order is chronological.
	sort.Sort(sort.Reverse(sort.StringSlice(ids)))
	if limit > 0 && len(ids) > limit {
		ids = ids[:limit]
	}
	out := make([]*OrchRun, 0, len(ids))
	var bad []OrchUnreadable
	for _, id := range ids {
		run, err := c.Get(job.ID(id))
		if err != nil {
			bad = append(bad, OrchUnreadable{JID: job.ID(id), Err: err})
			continue
		}
		out = append(out, run)
	}
	return out, bad, nil
}
