package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/jobsign"
	"github.com/halostat/halostat/internal/target"
	"github.com/halostat/halostat/internal/value"
)

// signatureRequirement is what `require_job_signature` asks for.
//
// SPEC 25.6 does not make this a switch: "the recommended configuration
// is to require signatures for `arbitrary_code` functions and for state
// application while leaving read-only functions unsigned. This is
// expressible per function class." So the setting takes `true`, `false`,
// or a list of classes, and an estate that wants the recommendation
// writes the recommendation.
type signatureRequirement struct {
	// all requires a signature on every job, which is `true`.
	all bool
	// classes are the named ones, empty when nothing is required.
	classes map[string]bool
}

// The function classes this build can require a signature for.
//
// Each is a property a node can decide for itself from the function's own
// signature, which is what makes it enforceable here: `state` is a state
// function that applies rather than one that renders, `arbitrary_code` is
// the declaration SPEC 23.5 already uses to keep `cmd.run` out of a
// wildcard grant, and `mutating` is everything that changes the machine.
const (
	classArbitraryCode = "arbitrary_code"
	classState         = "state"
	classMutating      = "mutating"
)

var signatureClasses = []string{classArbitraryCode, classState, classMutating}

// parseSignatureRequirement reads the setting.
//
// A value this build does not understand is fatal rather than ignored. It
// is a security control: an operator who writes `require_job_signature:
// arbitrarycode` and gets a node that quietly requires nothing has the
// worst of both worlds, and would have no way to find out.
func parseSignatureRequirement(raw any, ok bool) (signatureRequirement, error) {
	req := signatureRequirement{classes: map[string]bool{}}
	if !ok || raw == nil {
		return req, nil
	}
	switch t := raw.(type) {
	case bool:
		req.all = t
		return req, nil
	case string:
		// A single class, or a boolean somebody quoted.
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "true":
			req.all = true
			return req, nil
		case "false", "":
			return req, nil
		}
		return req, addClasses(req, []any{t})
	case []any:
		return req, addClasses(req, t)
	}
	return req, fmt.Errorf(
		"`require_job_signature` is true, false, or a list of %s, not %T",
		strings.Join(signatureClasses, ", "), raw)
}

func addClasses(req signatureRequirement, raw []any) error {
	for _, item := range raw {
		name, isString := item.(string)
		if !isString {
			return fmt.Errorf("`require_job_signature` lists %v, which is not a function class", item)
		}
		name = strings.ToLower(strings.TrimSpace(name))
		known := false
		for _, c := range signatureClasses {
			if name == c {
				known = true
				break
			}
		}
		if !known {
			return fmt.Errorf("`require_job_signature` names the function class %q; the classes are %s",
				name, strings.Join(signatureClasses, ", "))
		}
		req.classes[name] = true
	}
	return nil
}

// any reports whether anything at all needs a signature.
func (r signatureRequirement) any() bool { return r.all || len(r.classes) > 0 }

// String renders the requirement for a log line and for `doctor`.
func (r signatureRequirement) String() string {
	if r.all {
		return "every job"
	}
	if len(r.classes) == 0 {
		return "nothing"
	}
	var named []string
	for _, c := range signatureClasses {
		if r.classes[c] {
			named = append(named, c)
		}
	}
	return strings.Join(named, ", ")
}

// requires reports whether this function needs a signature, and which
// class made it so.
//
// A function this build does not ship requires one whenever anything
// does. It will fail in a moment with "no such function", and deciding
// that an unknown name is read-only is a decision about a function nobody
// has looked at — the safe direction is the one where a name that means
// nothing here cannot be the way past the control.
func (r signatureRequirement) requires(n *node, fun string) (bool, string) {
	if r.all {
		return true, "every job"
	}
	if len(r.classes) == 0 {
		return false, ""
	}
	if fn, isState := stateFunction(fun); isState {
		// The applying forms only. `state.show_highstate` renders and
		// changes nothing, and SPEC 25.6's recommendation is about
		// state *application*.
		if r.classes[classState] && applyingStateFunction(fn) {
			return true, classState
		}
		if r.classes[classMutating] && applyingStateFunction(fn) {
			return true, classMutating
		}
		return false, ""
	}
	sig, known := n.registry.Exec.Signatures().Lookup(fun)
	if !known {
		return true, "a function this build does not ship"
	}
	if writesGrains(fun) {
		return true, "a function that writes the grains signed targets are checked against"
	}
	if r.classes[classArbitraryCode] && sig.ArbitraryCode {
		return true, classArbitraryCode
	}
	if r.classes[classMutating] && sig.Mutates {
		return true, classMutating
	}
	return false, ""
}

// writesGrains reports whether an execution function changes this node's
// grains, which require a signature whenever any class does.
//
// A node checks that a signed job's target selects it, and a grain target
// is checked against these grains. Under the recommended requirement,
// `[arbitrary_code, state]`, `grains.set` is neither, so a hub that had
// been taken over could set `role: db` unsigned on every node it wanted
// and then deliver a job signed for `G@role:db` to all of them (finding
// 61 of the 2026-12-10 audit). Whoever may write the grains a signature
// is aimed by must be somebody who can sign. `sync_grains` is not here:
// it fetches extensions, which are signed by a key the hub does not hold.
//
// TestEveryMutatingGrainsFunctionNeedsASignature holds any later
// `grains.*` writer to this list.
func writesGrains(fun string) bool {
	return fun == "grains.set"
}

// applyingStateFunction reports whether a state function changes the
// machine, as opposed to rendering what it would do.
func applyingStateFunction(fn string) bool {
	switch fn {
	case "apply", "highstate", "sls":
		return true
	}
	return false
}

// signerKeys reads `job_signer_keys`.
//
// A line that is not a usable key is skipped with a warning and counted
// in halostat_node_trust_keys_skipped; it does not stop the node. It used
// to: trusting fewer keys than the operator wrote refuses jobs that were
// properly signed, and finding that out from a refused job is finding
// out too late. But this list is usually managed by the tree, and a node
// stopped over a line in it cannot be sent the highstate that corrects
// the line. Skipping fails closed, since a job has to verify against a
// key that is loaded, and the warning and the gauge are how the
// operator finds out instead of an exit (DIVERGENCE 5.793).
//
// It does not end every lock-out. With every line skipped and
// `require_job_signature` on, the node refuses every signed job, the
// corrective highstate among them. What it changes is that the node
// stays connected and says why, so the fault can be seen from the hub
// and from a scrape rather than only at the console.
func (n *node) signerKeys() []jobsign.SignerKey {
	keys, skipped := jobsign.ParseSignerKeys(n.cfg.StringSlice("job_signer_keys"))
	for _, err := range skipped {
		n.log.Warn("a job signer key was skipped",
			"setting", "job_signer_keys", "error", err.Error())
	}
	n.signerKeysSkipped = len(skipped)
	n.metrics.trustKeysSkipped("job_signer_keys", len(skipped))
	return keys
}

// checkJobSignature is SPEC 25.6's check, and it is the node's alone.
//
// Nothing the hub says can turn it off: the requirement is this node's
// configuration and the keys are this node's configuration, which is what
// makes it worth anything against a hub that has been taken over.
//
// Three things have to hold, and the order is the order an operator can
// act on. The function has to be one this node requires a signature for;
// the signature has to verify against a key this node trusts; and this
// node has to be one the signed target selects.
func (n *node) checkJobSignature(j *job.Job) (string, error) {
	required, why := n.signatureRequired.requires(n, j.Fun)
	if !required {
		return "", nil
	}
	if len(n.signerKeyList) == 0 {
		// A node asked to require signatures with no key to check them
		// against can run nothing at all. Said plainly, because the
		// symptom is every job refused.
		if n.signerKeysSkipped > 0 {
			// Said apart from the empty case, because the configuration
			// is not empty: an operator reading "is empty" looks at a
			// list with lines in it and believes the message is wrong.
			return "", fmt.Errorf(
				"this node requires a signature for %s (%s) and none of the %d lines in "+
					"`job_signer_keys` is a usable key; each was skipped at startup with a warning "+
					"saying why, so it can accept nothing", j.Fun, why, n.signerKeysSkipped)
		}
		return "", fmt.Errorf(
			"this node requires a signature for %s (%s) and `job_signer_keys` is empty, "+
				"so it can accept nothing", j.Fun, why)
	}
	signer, err := jobsign.Verify(n.signerKeyList, job.SigningPayload(j), j.Signature)
	if err != nil {
		return "", fmt.Errorf("this node requires a signature for %s (%s): %w", j.Fun, why, err)
	}
	if err := n.boundedSignedExpiry(j, time.Now()); err != nil {
		return "", err
	}
	if err := n.matchesSignedTarget(j); err != nil {
		return "", err
	}
	// The key's name travels back to the caller rather than onto the job
	// record: it is what this node worked out, not something the hub
	// sent, and the evidence record says so by recording it separately.
	return signer, nil
}

// DefaultSignatureMaxTTL is how far ahead a signed job's expiry may lie
// when it arrives, unless `job_signature_max_ttl` says otherwise.
//
// An hour: four times the fifteen minutes `halostat-hub run --sign-key`
// signs for by default (job.DefaultTTL), and the same as the longest
// lifetime the hub itself ever gives a job unasked, a queued one's
// (hub.QueuedTTL). Every job signed with the defaults fits with room to
// spare, and an operator who signs with a longer `--ttl` raises this on
// the nodes that should honour it, deliberately.
const DefaultSignatureMaxTTL = time.Hour

// signatureExpirySkew is the clock difference tolerated between the
// signer and this node before an expiry counts as too far ahead. A
// minute, which is what `doctor`'s clock check tolerates for the same
// reason: nothing this decides turns on less.
const signatureExpirySkew = time.Minute

// boundedSignedExpiry refuses a signed job whose expiry is further off
// than this node allows.
//
// Verify has already refused one with no expiry at all. This is the other
// half: an expiry a decade away is a permanent authorisation spelt
// differently, and a hub holding one can deliver it whenever suits it.
// The bound is also what keeps the set of signed jobs a node must
// remember to refuse a replay finite (DIVERGENCE 5.330; that record is
// 5.328's, `<state_dir>/signed-jobs`).
//
// Measured against the time the job arrives, so a job that waited in a
// queue for an offline node is judged on what it has left, not on what
// it was signed for.
func (n *node) boundedSignedExpiry(j *job.Job, now time.Time) error {
	limit := n.cfg.Duration("job_signature_max_ttl", DefaultSignatureMaxTTL)
	if limit <= 0 {
		limit = DefaultSignatureMaxTTL
	}
	if ahead := j.Expires.Sub(now); ahead > limit+signatureExpirySkew {
		return fmt.Errorf(
			"this job's signature verifies and authorises it until %s, %s from now, and this node "+
				"accepts a signed job for at most %s (`job_signature_max_ttl`); sign it with a "+
				"shorter --ttl, or raise the setting on the nodes that should accept it",
			j.Expires.UTC().Format(time.RFC3339), ahead.Round(time.Second), limit)
	}
	return nil
}

// matchesSignedTarget checks that this node is one the signature
// authorised the job for.
//
// Without it the signature says what may be run and not where, so a hub
// that has been taken over can take a legitimate signed `state.apply` for
// one host and deliver it to every other: each one verifies the signature
// perfectly and applies a tree meant for somebody else. SPEC 25.6 does
// not ask for this check and the guarantee it names -- hub compromise
// must not equal fleet compromise -- does not survive without it.
//
// A target this node cannot evaluate about itself is refused rather than
// waved through. A nodegroup is the case: it is defined in the hub's
// configuration, so a node has no way to know whether it is in one, and
// "I could not check" must not mean "accepted" in the one control whose
// purpose is to distrust the hub. The refusal names the kind, so an
// operator who signs by nodegroup finds out at once rather than on the
// day it matters.
func (n *node) matchesSignedTarget(j *job.Job) error {
	if j.Target == "" {
		return fmt.Errorf(
			"this job's signature verifies and the job carries no target, so this node " +
				"cannot tell whether it was meant for it; the hub that sent it is older than " +
				"signed targeting")
	}
	kind, ok := target.KindFromFlag(j.TargetKind)
	if !ok {
		return fmt.Errorf("the signed target kind %q is not one this node knows", j.TargetKind)
	}
	// No nodegroups: this node has none and cannot have any, so an
	// expression naming one fails to compile here and is refused below
	// with the reason.
	matcher, err := target.Compile(kind, j.Target, nil)
	if err != nil {
		return fmt.Errorf(
			"this node cannot check that a signed job targeted at %q (%s) was meant for it: %w; "+
				"sign jobs with a target a node can evaluate about itself",
			j.Target, j.TargetKind, err)
	}
	// Pillar a hub compiled is the hub's word, and this check exists not
	// to take the hub's word. A hub that has been taken over sets the
	// pillar key in each node it wants, and a job signed for `I@role:db`
	// runs on all of them (finding 25 of the 2026-12-10 audit). So a
	// target that reads pillar is refused, as a nodegroup is, whenever the
	// hub supplies this node's pillar -- decided from the expression, not
	// from whether evaluation reached the term, so that `G@os:FreeBSD or
	// I@role:db` is refused on every node alike rather than on some. A node
	// that compiles its own pillar can still evaluate one.
	if matcher.ReadsPillar() && n.hubPillar != nil {
		return fmt.Errorf(
			"this node cannot check that a signed job targeted at %q (%s) was meant for it: "+
				"the target reads pillar, and this node's pillar is compiled by the hub, which a "+
				"signature exists to not have to trust; sign jobs with a target of names, globs "+
				"or grains", j.Target, j.TargetKind)
	}
	// Pillar is loaded only if a pillar term is actually evaluated, and
	// a failure to load it is remembered rather than handed to the
	// matcher. See signedTargetPillar.
	var pillarErr error
	hit := matcher.Match(target.Node{ID: n.nodeID, Grains: n.grainsNow(),
		LoadPillar: n.signedTargetPillar(&pillarErr)})
	if pillarErr != nil {
		return fmt.Errorf(
			"this node cannot check that a signed job targeted at %q (%s) was meant for it: "+
				"the target reads pillar and this node's pillar did not compile: %w",
			j.Target, j.TargetKind, pillarErr)
	}
	if !hit {
		return fmt.Errorf(
			"this job is signed for %q (%s) and this node is %s, which does not match it",
			j.Target, j.TargetKind, n.nodeID)
	}
	return nil
}

// signedTargetPillar is the loader a signed target reads this node's
// pillar through, recording in failed why it could not.
//
// Lazy, because pillar compilation on this node is a round trip to the
// hub, or a full local render, and doing it in front of every signed job
// would put one of those before nearly all of them -- which are targeted
// by name, glob or grain and never look at pillar. SPEC 30's latency
// targets are the reason to notice. The matcher asks the loader only
// when a pillar term is evaluated, and `and`/`or` short-circuit, so
// `G@os:FreeBSD or I@role:db` on a FreeBSD node never compiles at all.
// This used to be decided beforehand by scanning the expression for
// `I@` and `J@`; the matcher deciding as it evaluates is the same
// question answered by the thing that parsed it.
//
// A failure is not an empty pillar. That was the old answer -- "a nil
// pillar matches nothing", so a broken pillar refuses the job -- and it
// held only for a positive term. Under `not` the empty pillar is a
// *match*: `not I@role:db` is true of a node with no `role`, so a
// database host whose pillar would not render accepted a job signed for
// everything except the database hosts. The matcher cannot report
// "undecided" from a boolean (target.Node.LoadPillar says so), so the
// caller has to: matchesSignedTarget refuses whenever failed is set,
// whichever way the match came out. The hub's resolver makes the same
// refusal for the same reason, DIVERGENCE 5.204; this is the node's copy
// of that decision, and it is the copy that matters, because it is the
// one that does not trust the hub.
func (n *node) signedTargetPillar(failed *error) func() *value.Map {
	var compiled *value.Map
	loaded := false
	return func() *value.Map {
		if !loaded {
			loaded = true
			p, err := n.compilePillarOrErr()
			if err != nil {
				*failed = err
			} else {
				compiled = p
			}
		}
		return compiled
	}
}

// signatureSummary is what the agent logs at startup, so that an estate
// can see what a node will insist on without asking it to run something.
func (n *node) signatureSummary() string {
	if !n.signatureRequired.any() {
		return "no job signature is required"
	}
	return fmt.Sprintf("a signature is required for %s, from %d trusted key(s)",
		n.signatureRequired, len(n.signerKeyList))
}
