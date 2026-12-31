package hub

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/eventbus"
	"github.com/halostat/halostat/internal/fileserver"
	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/render"
	"github.com/halostat/halostat/internal/template"
	"github.com/halostat/halostat/internal/value"
)

// The reaction types of SPEC 18.1.
const (
	// ReactLocal is a remote execution job.
	ReactLocal = "local"
	// ReactRunner is a hub runner.
	ReactRunner = "runner"
	// ReactWheel is a hub management function. This build has one
	// hub-function namespace, so it reaches the runner registry.
	ReactWheel = "wheel"
	// ReactCaller is a local execution on the node that fired the
	// event, used from a node's own reactor.
	ReactCaller = "caller"
)

// Reaction is one declaration in a reaction SLS: what to run and how.
type Reaction struct {
	// ID is the declaration name, which is what a report names.
	ID string
	// Kind is local, runner, wheel, or caller.
	Kind string
	// Fun is the function, after the kind.
	Fun string
	// Target is `tgt` for a local reaction.
	Target     string
	TargetKind string
	Arg        []string
	Kwarg      map[string]any
	// RunParallel is `run_parallel`, SPEC 9.6's `--parallel` for the job a
	// local or caller reaction sends. RunParallelSet records that it was
	// written at all, so that a runner or wheel reaction that carries it
	// is refused even when it says false.
	RunParallel    bool
	RunParallelSet bool
	// SLS is the file it came from, for a diagnostic that names it.
	SLS string
}

// Describe renders the reaction for a report.
func (r Reaction) Describe() string { return r.Kind + "." + r.Fun }

// renderReaction renders one reaction file against an event.
//
// The template context is SPEC 18.1's: `data`, `tag`, `id`, `grains`,
// and `pillar`. `salt` is absent -- SPEC 25.5 restricts the hub's
// dispatcher to a named safe set, and this build gives a reaction none
// rather than one that has not been audited against that list.
func (s *Server) renderReaction(path string, e *eventbus.Event) (*value.Map, error) {
	src, name, err := s.readReaction(path)
	if err != nil {
		return nil, err
	}

	data := value.NewMap(len(e.Data) + 4)
	for _, k := range sortedKeys(e.Data) {
		data.Set(k, e.Data[k])
	}
	// Salt's reaction SLS reads `data['id']` for the node that caused
	// the event, and `data['_stamp']` and its neighbours for the
	// envelope. Both are put where an existing reaction looks.
	//
	// `id` is set over whatever the data said, not only where it said
	// nothing. A node writes its event's data, and may be compromised
	// (THREAT-MODEL.md, P3); it does not write e.Node, which the hub took
	// from the certificate that posted the event. This used to fill `id`
	// only when the data had none, so a node that sent `{"id": "db1"}`
	// made `tgt: {{ data['id'] }}` -- the handbook's "react at the node
	// that spoke", and Salt's usual idiom -- dispatch at db1, or at `*`,
	// with the reactor principal's authority. DIVERGENCE 5.821.
	//
	// Only where there is an e.Node. An event the hub raised about no
	// node, or that an operator or webhook sent through the API, has no
	// certificate to speak for it, and an `id` in its data is all there
	// is. The bus keeps the data as the node sent it, so `event listen`
	// still shows what was claimed.
	if e.Node != "" {
		data.Set("id", e.Node)
	}
	data.Set("_tag", e.Tag)
	data.Set("_stamp", e.Stamp.UTC().Format("2006-01-02T15:04:05.000000Z07:00"))
	if e.Correlation != "" {
		data.Set("_correlation", e.Correlation)
	}

	res, err := render.Render(src, render.Options{
		File:   name,
		SLS:    strings.TrimSuffix(filepath.Base(name), ".sls"),
		Env:    "base",
		NodeID: e.Node,
		Grains: value.NewMap(0),
		Pillar: value.NewMap(0),
		Config: s.configValues(),
		// Strict, because a reaction that silently reads an undefined
		// name is one that dispatches the wrong job or none at all,
		// and the event that triggered it will not come again.
		Undefined: template.Strict,
		Extra: map[string]any{
			ReactionData: data,
			ReactionTag:  e.Tag,
			"id":         e.Node,
		},
	})
	for _, w := range res.Warnings {
		s.warn(w.String(), "component", "reactor", "file", name)
	}
	// What the reaction rendered to, for the event that triggered it, at
	// debug level. DIVERGENCE 5.261.
	if s.Log != nil && res.Text != "" {
		s.Log.Debug("rendered", "component", "reactor", "file", name, "tag", e.Tag,
			"pipeline", strings.Join(res.Pipeline, "|"), "rendered", res.Text)
	}
	if err != nil {
		return nil, err
	}
	if res.Value == nil {
		// An empty reaction is legitimate: a template may decide this
		// event needs nothing.
		return value.NewMap(0), nil
	}
	doc, ok := res.Value.(*value.Map)
	if !ok {
		return nil, fmt.Errorf("%s: a reaction is a mapping of declarations, not %s",
			name, value.TypeName(res.Value))
	}
	return doc, nil
}

// readReaction resolves a reaction file, from the hub's tree when it is
// named as one and from the filesystem otherwise.
//
// SPEC 18.1 writes them as absolute paths, which is what an operator
// with a `/srv/reactor` directory has. A `salt://` name is accepted too,
// because an estate that keeps its reactions in the state tree should
// not have to keep them twice.
func (s *Server) readReaction(path string) ([]byte, string, error) {
	if fileserver.IsManagedURI(path) {
		if s.Files == nil {
			return nil, "", fmt.Errorf("%s names the hub's tree and this hub serves none", path)
		}
		env := fileserver.EnvFromURI(path, "base")
		rel := fileserver.StripScheme(path)
		src, resolved, err := s.Files.Read(env, rel)
		if err != nil {
			return nil, "", fmt.Errorf("%s: %w", path, err)
		}
		return src, resolved, nil
	}
	src, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, "", fmt.Errorf("reading the reaction: %w", err)
	}
	return src, path, nil
}

// parseReactions turns a rendered reaction document into what to run.
//
// The declaration form is Salt's and is not a state declaration:
// `local.service.restart` is the kind, the module, and the function,
// and the state compiler would read it as a module called
// `local.service`. A reaction has no requisites and no ordering either,
// so it gets a parser of its own rather than a compiler bent to fit.
func parseReactions(doc *value.Map, sls string) ([]Reaction, error) {
	var out []Reaction
	for _, decl := range doc.Entries() {
		id := value.KeyString(decl.Key)
		body, ok := decl.Val.(*value.Map)
		if !ok {
			return nil, fmt.Errorf("%s: %s is not a mapping of one reaction", sls, id)
		}
		if body.Len() != 1 {
			return nil, fmt.Errorf("%s: %s declares %d reactions; each declaration runs one thing",
				sls, id, body.Len())
		}
		call := body.Entries()[0]
		kind, fun, found := strings.Cut(value.KeyString(call.Key), ".")
		if !found || fun == "" {
			return nil, fmt.Errorf("%s: %s: %q is not a reaction; it is written as "+
				"local.<function>, runner.<function>, wheel.<function>, or caller.<function>",
				sls, id, value.KeyString(call.Key))
		}
		switch kind {
		case ReactLocal, ReactRunner, ReactWheel, ReactCaller:
		default:
			return nil, fmt.Errorf("%s: %s: %q is not a reaction type; there are "+
				"local, runner, wheel, and caller", sls, id, kind)
		}

		r := Reaction{ID: id, Kind: kind, Fun: fun, SLS: sls}
		if err := applyReactionArgs(&r, call.Val); err != nil {
			return nil, fmt.Errorf("%s: %s: %w", sls, id, err)
		}
		if r.Kind == ReactLocal && r.Target == "" {
			return nil, fmt.Errorf("%s: %s: a local reaction needs `tgt`", sls, id)
		}

		// `tgt` belongs to a local reaction. A caller reaction runs on the
		// node that fired the event and nowhere else (see runReactions), and
		// a runner or wheel reaction runs on the hub, so a `tgt` on any of
		// them was accepted and then ignored: the operator who wrote
		// `caller.service.restart` with `tgt: db*` read a reaction that
		// restarted a service on the database hosts, and got one that
		// restarted it on the node that fired the event. Refused where it is
		// written, which is where it can be fixed. DIVERGENCE 5.522.
		if r.Kind != ReactLocal && (r.Target != "" || r.TargetKind != "") {
			return nil, fmt.Errorf("%s: %s: `tgt` and `tgt_type` apply to a local reaction; "+
				"a %s reaction %s", sls, id, r.Kind, whereItRuns(r.Kind))
		}
		if err := checkRunParallel(r); err != nil {
			return nil, fmt.Errorf("%s: %s: %w", sls, id, err)
		}
		out = append(out, r)
	}
	return out, nil
}

// checkRunParallel refuses a `run_parallel` that could not do what it says.
//
// A runner or wheel reaction runs on the hub and sends no job, so there is
// nothing for the flag to reach; it is refused whatever its value, as `tgt`
// is on those kinds, because its presence says the author thinks the
// reaction is something it is not. A local or caller reaction that sends a
// state run and asks for it to share the node is refused too: a state run
// always runs alone (SPEC 9.6), so the job would wait whatever the
// reaction says. `run_parallel: false` on one says what will happen anyway
// and is allowed.
func checkRunParallel(r Reaction) error {
	if !r.RunParallelSet {
		return nil
	}
	switch r.Kind {
	case ReactRunner, ReactWheel:
		return fmt.Errorf("`run_parallel` applies to a job sent to nodes; a %s reaction %s and sends none",
			r.Kind, whereItRuns(r.Kind))
	}
	if r.RunParallel && job.AlwaysAlone(r.Fun) {
		return fmt.Errorf("`run_parallel: true` is refused: %s is a state run, which always runs "+
			"alone on a node (SPEC section 9.6); remove it, or set it to false", r.Fun)
	}
	return nil
}

// whereItRuns says where a reaction of a kind that takes no target runs, for
// the message that refuses one.
func whereItRuns(kind string) string {
	if kind == ReactCaller {
		return "runs on the node that fired the event"
	}
	return "runs on the hub"
}

// applyReactionArgs reads the list of single-key mappings under a
// reaction, which is the shape a state declaration uses and which an
// existing reaction SLS is written in.
func applyReactionArgs(r *Reaction, v any) error {
	if v == nil {
		return nil
	}
	items, ok := v.([]any)
	if !ok {
		return fmt.Errorf("the arguments are a list of single-key mappings, not %s", value.TypeName(v))
	}
	for _, item := range items {
		m, ok := item.(*value.Map)
		if !ok || m.Len() != 1 {
			return fmt.Errorf("each argument is a mapping of one key to its value")
		}
		e := m.Entries()[0]
		name := value.KeyString(e.Key)
		switch name {
		case "tgt":
			r.Target = value.KeyString(e.Val)
		case "tgt_type", "expr_form":
			r.TargetKind = value.KeyString(e.Val)
		case "arg", "args":
			// Salt's reactor accepts both spellings, and `args` as a
			// mapping is how the SPEC 18.1 example passes keywords.
			if m, ok := e.Val.(*value.Map); ok {
				r.Kwarg = mapToKwargs(m)
				continue
			}
			list, ok := e.Val.([]any)
			if !ok {
				return fmt.Errorf("`%s` is a list, or a mapping of keyword arguments", name)
			}
			for _, a := range list {
				// A job's arguments are strings. A mapping or a list in one
				// was flattened by KeyString into Go's printing of a
				// pointer, which is not what the author wrote and not
				// anything the function can use; keywords are what a
				// structure is for. DIVERGENCE 5.522.
				switch a.(type) {
				case string, int64, float64, bool, nil:
					r.Arg = append(r.Arg, value.KeyString(a))
				default:
					return fmt.Errorf("an entry of `%s` is %s, and a reaction's positional "+
						"arguments are scalars; pass a structure as a keyword under `kwarg`",
						name, value.TypeName(a))
				}
			}
		case "kwarg", "kwargs":
			m, ok := e.Val.(*value.Map)
			if !ok {
				return fmt.Errorf("`%s` is a mapping", name)
			}
			r.Kwarg = mapToKwargs(m)
		case "run_parallel":
			// A boolean and nothing else. A reaction has no signature to
			// coerce against, and a string here is most likely a template
			// that rendered something unexpected; reading "no" as true,
			// which value.Truthy would, is the wrong way for that to fail.
			b, ok := e.Val.(bool)
			if !ok {
				return fmt.Errorf("`run_parallel` is true or false, not %s", value.TypeName(e.Val))
			}
			r.RunParallel, r.RunParallelSet = b, true
		default:
			return fmt.Errorf("%q is not a reaction argument; there are tgt, tgt_type, arg, kwarg, "+
				"and run_parallel", name)
		}
	}
	return nil
}

func mapToKwargs(m *value.Map) map[string]any {
	out := make(map[string]any, m.Len())
	for _, e := range m.Entries() {
		out[value.KeyString(e.Key)] = e.Val
	}
	return out
}

// ReactionResult is what one reaction did.
type ReactionResult struct {
	Reaction Reaction
	// JID is the job or runner call it produced.
	JID string
	// Nodes is who a local reaction reached.
	Nodes []string
	Error string
}

// Succeeded reports whether the reaction dispatched.
func (r ReactionResult) Succeeded() bool { return r.Error == "" }

// runReactions dispatches every reaction from one file.
//
// Each is authorized as the entry's principal, exactly like a human
// caller: SPEC 18.3's departure from Salt, where the reactor runs with
// the control plane's full privilege and a node that can fire the right
// event can therefore cause anything.
func (s *Server) runReactions(ctx context.Context, entry ReactorEntry, e *eventbus.Event, reactions []Reaction) []ReactionResult {
	out := make([]ReactionResult, 0, len(reactions))
	for _, r := range reactions {
		res := ReactionResult{Reaction: r}
		switch r.Kind {
		case ReactLocal:
			j, err := s.DispatchAs(entry.Principal, Submission{
				Target:      r.Target,
				TargetKind:  r.TargetKind,
				Fun:         r.Fun,
				Arg:         r.Arg,
				Kwarg:       r.Kwarg,
				Parallel:    r.RunParallel,
				Correlation: correlationOf(e),
			})
			if err != nil {
				res.Error = err.Error()
				break
			}
			res.JID, res.Nodes = string(j.JID), j.Nodes

		case ReactCaller:
			// The node that fired the event, and only that node. A
			// reaction that could name another node would let one node
			// cause execution on another by choosing a tag.
			if e.Node == "" {
				res.Error = "a caller reaction runs on the node that fired the event, and this event names none"
				break
			}
			j, err := s.DispatchAs(entry.Principal, Submission{
				Target:      e.Node,
				TargetKind:  "L",
				Fun:         r.Fun,
				Arg:         r.Arg,
				Kwarg:       r.Kwarg,
				Parallel:    r.RunParallel,
				Correlation: correlationOf(e),
			})
			if err != nil {
				res.Error = err.Error()
				break
			}
			res.JID, res.Nodes = string(j.JID), j.Nodes

		case ReactRunner, ReactWheel:
			outcome, err := s.CallRunner(ctx, RunnerCall{
				Principal: entry.Principal,
				Fun:       r.Fun,
				Arg:       r.Arg,
				Kwarg:     r.Kwarg,
			})
			if err != nil {
				res.Error = err.Error()
				break
			}
			res.JID = string(outcome.JID)
			if !outcome.Success {
				res.Error = outcome.Err
			}
		}
		out = append(out, res)
	}
	return out
}

// correlationOf is the chain an event belongs to, so that what a
// reaction causes can be traced back to what caused the reaction. The
// reactor names one before it acts, so this is only a fallback for a
// caller that did not go through it -- `reactor.test`, which dispatches
// nothing.
func correlationOf(e *eventbus.Event) string {
	if e.Correlation != "" {
		return e.Correlation
	}
	return e.Offset
}

// reactionTimeout is SPEC 18.2's per-reaction bound on rendering and
// dispatch. The job a reaction dispatches has its own.
const reactionTimeout = 60 * time.Second

// The names a reaction template is given beyond the ordinary render
// context. `id` is in that context already.
//
// Exported because a reactor SLS is a `.sls` like any other and nothing
// in the file says which it is, so the migration audit cannot tell them
// apart and would report every use of `data` or `tag` in one as an
// undefined name. Two lists would drift, and each name missing from the
// audit's copy becomes a finding against a tree that is fine.
const (
	ReactionData = "data"
	ReactionTag  = "tag"
)

// ReactionContextNames is what a reaction template may read without
// defining it.
func ReactionContextNames() []string {
	return []string{ReactionData, ReactionTag}
}
