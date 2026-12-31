package api

import (
	"fmt"
	"net/http"

	"github.com/halostat/halostat/internal/apitoken"
	"github.com/halostat/halostat/internal/policy"
)

// authorize decides whether the operator behind a token may ask for
// something.
//
// This is the first of two checks, not the only one. The API then
// forwards to the hub under its own certificate, and the hub authorizes
// that certificate against the same policy file. Both have to pass:
//
//   - The operator's check is what stops an authenticated user doing
//     more than their roles allow. Without it, logging in would hand
//     out the API's whole authority.
//   - The hub's check is what bounds the API itself. SPEC 5.2 makes
//     the API a client precisely so that compromising it yields one
//     certificate with one grant rather than the control plane.
//
// An estate that grants the API less than the sum of its operators gets
// exactly that, which is a real control and not an accident.
func (s *Server) authorize(w http.ResponseWriter, token *apitoken.Token, req policy.Request) bool {
	req.Principal = token.Principal
	// The roles frozen into the token, not the roles the principal has
	// now: a role taken away is a reason to revoke, and a role added
	// should not widen a token already in someone's hands. SPEC 23.6.
	current, err := s.policyNow()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, policyBroken)
		return false
	}
	decision := current.AuthorizeAs(req, token.Roles)
	if decision.Allowed {
		s.info("authorized",
			"principal", token.Principal, "fun", req.Fun, "target", req.Target,
			"role", decision.Role, "rule", decision.RuleIndex)
		return true
	}
	s.warn("refused by policy",
		"principal", token.Principal, "fun", req.Fun, "target", req.Target,
		"reason", decision.Reason)
	writeError(w, http.StatusForbidden, decision.Reason)
	return false
}

// requestFor builds one authorization question about a runner, or
// about anything else that names no fleet target.
func requestFor(fun, target string, arg []string, kwarg map[string]any, runner bool) policy.Request {
	return policy.Request{
		Target: target,
		Fun:    fun,
		Arg:    arg,
		Kwarg:  kwarg,
		Runner: runner,
	}
}

// jobRequestFor builds the authorization question for a fleet job.
//
// kind is the target kind the request will be forwarded to the hub
// with, and has to be: the policy reads `web1.prod,db1.prod` as one
// node-shaped string under glob and as two nodes under list, and an API
// that authorized the first and forwarded the second let a `web*.prod`
// role reach db1.prod. Taking the kind as a required argument, rather
// than a field someone may forget to set, is the point. DIVERGENCE 5.296.
//
// test is the request's dry-run flag, which travels beside the keywords and
// is a keyword on the wire; a role that requires `test: true` is answered on
// it, and a caller that left it out would have every dry run refused.
// DIVERGENCE 5.493.
//
// env is the `saltenv` the job will be submitted with, required for the
// reason kind is: a role's allow_env and deny_env judge it, and a question
// that left it out would let a role limited to `base` run from any branch
// (issue 620).
func jobRequestFor(fun, target, kind string, arg []string, kwarg map[string]any, test bool, env string) policy.Request {
	req := requestFor(fun, target, arg, kwarg, false)
	req.TargetKind = kind
	req.Test = test
	req.Env = env
	return req
}

// errUnknownClient names the client types SPEC 22.1 preserves from
// Salt's netapi, and which of them this build serves.
func errUnknownClient(client string) error {
	return fmt.Errorf(
		"%q is not a client type this build serves; there are local, local_async, "+
			"local_batch, runner, runner_async, and wheel. `ssh` arrives with agentless "+
			"mode in phase 5", client)
}

// policyBroken is the answer while policy.yaml does not load. Not 403: the
// request was not judged, and the operator who can fix it reads the log.
const policyBroken = "the policy file does not load, so nothing is authorized until it is fixed; the API's log says why"

// policyNow is the policy to judge a request by: PolicySource's answer now
// when there is one, or Policy. An error is the file failing to load, and
// is logged once per distinct error by the source's reporter.
func (s *Server) policyNow() (*policy.Policy, error) {
	if s.PolicySource == nil {
		return s.Policy, nil
	}
	return s.PolicySource.Current()
}
