package api

import (
	"net/http"
	"strings"

	"github.com/halostat/halostat/internal/apitoken"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/transport"
	"github.com/halostat/halostat/internal/value"
)

// nodeList is `GET /v1/nodes`: every node with its grains, whether it
// is connected, and when it was last seen.
//
// Two calls to the hub rather than one per node: the cached grains for
// the whole estate, and the connected set. A hundred nodes should not
// be a hundred round trips.
func (s *Server) nodeList(w http.ResponseWriter, r *http.Request, token *apitoken.Token) {
	if !s.authorize(w, token, requestFor("cache.grains", "", nil, nil, true)) {
		return
	}
	cached, err := s.runner(r, token, "cache.grains", nil, nil)
	if err != nil {
		s.hubError(w, "reading the node cache", err)
		return
	}
	up, err := s.runner(r, token, "manage.up", nil, nil)
	if err != nil {
		s.hubError(w, "reading the connected set", err)
		return
	}

	connected := map[string]bool{}
	if list, ok := up.([]any); ok {
		for _, id := range list {
			connected[value.KeyString(id)] = true
		}
	}
	nodes, ok := cached.(*value.Map)
	if !ok {
		writeJSON(w, http.StatusOK, value.NewMap(0))
		return
	}
	out := value.NewMap(nodes.Len())
	for _, e := range nodes.Entries() {
		id := value.KeyString(e.Key)
		entry, ok := e.Val.(*value.Map)
		if !ok {
			continue
		}
		entry.Set("connected", connected[id])
		out.Set(id, entry)
	}
	writeJSON(w, http.StatusOK, out)
}

// nodeDetail is `GET /v1/nodes/{id}` and `POST /v1/nodes/{id}/state`.
func (s *Server) nodeDetail(w http.ResponseWriter, r *http.Request, token *apitoken.Token) {
	rest := strings.TrimPrefix(r.URL.Path, "/v1/nodes/")
	id, action, _ := strings.Cut(rest, "/")
	if id == "" {
		writeError(w, http.StatusBadRequest, "that is not a node identifier")
		return
	}
	// The segment is one node, so it is held to what a node may enrol
	// as. `/state` submits it as a list target, and a list splits on
	// commas: `/v1/nodes/web1.prod,db1.prod/state` was two nodes through
	// an endpoint that says it is one. The policy now authorizes each
	// element of a list, which closes the escalation; refusing the
	// segment here is the other half, so the endpoint means what its
	// path says whatever the policy grants. DIVERGENCE 5.296.
	if err := pki.ValidateNodeID(id); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	switch {
	case action == "" && r.Method == http.MethodGet:
		if !s.authorize(w, token, requestFor("cache.grains", "", []string{id}, nil, true)) {
			return
		}
		s.forwardRunner(w, r, token, "cache.grains", []string{id}, nil)

	case action == "state" && r.Method == http.MethodPost:
		s.applyState(w, r, token, id)

	default:
		writeError(w, http.StatusNotFound,
			"a node takes GET, and POST to its /state")
	}
}

// StateRequest is what `POST /v1/nodes/{id}/state` takes.
type StateRequest struct {
	// SLS are the states to apply. Empty is a highstate.
	SLS  []string `json:"sls,omitempty"`
	Env  string   `json:"saltenv,omitempty"`
	Test bool     `json:"test,omitempty"`
	// Timeout bounds the wait, as `/v1/run` does.
	Timeout string `json:"timeout,omitempty"`
}

// applyState runs state on one node.
//
// Targeted by list, not by glob: the node is in the path, and a path
// that was read as a pattern would let `/v1/nodes/*/state` apply to the
// estate through an endpoint that says it applies to one machine.
func (s *Server) applyState(w http.ResponseWriter, r *http.Request, token *apitoken.Token, id string) {
	var req StateRequest
	if r.ContentLength != 0 {
		if err := readJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	// One kind, named once, for the question and for the job.
	const kind = "L"
	if !s.authorize(w, token, jobRequestFor("state.apply", id, kind, req.SLS, nil, req.Test, req.Env)) {
		return
	}

	res, err := s.Hub.Submit(r.Context(), transport.SubmitRequest{
		Target:     id,
		TargetKind: kind,
		Fun:        "state.apply",
		Arg:        req.SLS,
		Env:        req.Env,
		Test:       req.Test,
		OnBehalfOf: token.Principal,
	})
	if err != nil {
		s.hubError(w, "submitting the state run", err)
		return
	}
	s.gather(w, r, res, req.Timeout)
}

// keys is `GET`, `POST`, and `DELETE` on `/v1/keys`: the enrollment
// management of SPEC 7.4, subject to RBAC like everything else.
func (s *Server) keys(w http.ResponseWriter, r *http.Request, token *apitoken.Token) {
	id := strings.TrimPrefix(r.URL.Path, "/v1/keys")
	id = strings.TrimPrefix(id, "/")

	switch r.Method {
	case http.MethodGet:
		if !s.authorize(w, token, requestFor("key.list", "", nil, nil, true)) {
			return
		}
		s.forwardRunner(w, r, token, "key.list", nil, nil)

	case http.MethodPost:
		var req struct {
			Node   string `json:"node"`
			Action string `json:"action"`
			Reason string `json:"reason,omitempty"`
		}
		if err := readJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.Node == "" {
			writeError(w, http.StatusBadRequest, "a key decision names the node")
			return
		}
		fun := "key." + req.Action
		switch req.Action {
		case "accept", "reject", "revoke":
		default:
			writeError(w, http.StatusBadRequest,
				"a key decision is accept, reject, or revoke; deleting is DELETE")
			return
		}
		if !s.authorize(w, token, requestFor(fun, "", []string{req.Node}, nil, true)) {
			return
		}
		kwargs := map[string]any{}
		if req.Reason != "" {
			kwargs["reason"] = req.Reason
		}
		s.forwardRunner(w, r, token, fun, []string{req.Node}, kwargs)

	case http.MethodDelete:
		if id == "" {
			writeError(w, http.StatusBadRequest, "deleting a key names the node in the path")
			return
		}
		if !s.authorize(w, token, requestFor("key.delete", "", []string{id}, nil, true)) {
			return
		}
		s.forwardRunner(w, r, token, "key.delete", []string{id}, nil)

	default:
		writeError(w, http.StatusMethodNotAllowed, "keys take GET, POST, and DELETE")
	}
}

// OrchRequest is what `POST /v1/orch` takes.
type OrchRequest struct {
	SLS    string         `json:"sls"`
	Env    string         `json:"saltenv,omitempty"`
	Pillar map[string]any `json:"pillar,omitempty"`
	Test   bool           `json:"test,omitempty"`
}

// orchestrate is `POST /v1/orch`.
func (s *Server) orchestrate(w http.ResponseWriter, r *http.Request, token *apitoken.Token) {
	var req OrchRequest
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.SLS == "" {
		writeError(w, http.StatusBadRequest, "an orchestration needs `sls`")
		return
	}
	kwargs := map[string]any{"sls": req.SLS}
	if req.Env != "" {
		kwargs["env"] = req.Env
	}
	if req.Test {
		kwargs["test"] = true
	}
	if len(req.Pillar) > 0 {
		kwargs["pillar"] = req.Pillar
	}
	// The question asked is the call forwarded, argument for argument.
	// This used to authorize the name as a positional argument with no
	// keyword arguments and then forward everything as keywords, so a
	// role's deny_kwargs never saw the `pillar` that reached the hub --
	// and the hub cannot catch it, because it judges this service's
	// principal, not the caller's. Asking about the keywords is sound
	// only because the policy now judges a keyword `sls` against
	// allow_mods and deny_sls; before that, this change would have
	// opened allow_mods instead of closing deny_kwargs. Issue 321 M-17;
	// DIVERGENCE 5.321.
	if !s.authorize(w, token, requestFor("state.orchestrate", "", nil, kwargs, true)) {
		return
	}
	s.forwardRunner(w, r, token, "state.orchestrate", nil, kwargs)
}

// orchDetail is `GET /v1/orch/{jid}`: the timeline.
func (s *Server) orchDetail(w http.ResponseWriter, r *http.Request, token *apitoken.Token) {
	jid := strings.TrimPrefix(r.URL.Path, "/v1/orch/")
	if jid == "" || strings.Contains(jid, "/") {
		writeError(w, http.StatusBadRequest, "that is not an orchestration identifier")
		return
	}
	if !s.authorize(w, token, requestFor("state.orch_show", "", []string{jid}, nil, true)) {
		return
	}
	s.forwardRunner(w, r, token, "state.orch_show", []string{jid}, nil)
}

// pillar is `GET /v1/pillar/{id}`.
//
// Behind a distinct high-privilege permission, per SPEC 22.1: reading
// one node's compiled pillar is reading its secrets, and a role written
// to let someone restart a service must not carry it because the
// function list said `*`. The role has to name it.
//
// The handler used to say so with a flag on the request, which made it
// the one route that did; `POST /v1/run` reached the same runner without
// it. The policy knows `pillar.show_pillar` is never granted by a
// wildcard now, whoever asks (DIVERGENCE 5.563).
func (s *Server) pillar(w http.ResponseWriter, r *http.Request, token *apitoken.Token) {
	id := strings.TrimPrefix(r.URL.Path, "/v1/pillar/")
	if id == "" || strings.Contains(id, "/") {
		writeError(w, http.StatusBadRequest, "that is not a node identifier")
		return
	}
	if !s.authorize(w, token, requestFor("pillar.show_pillar", "", []string{id}, nil, true)) {
		return
	}
	s.forwardRunner(w, r, token, "pillar.show_pillar", []string{id}, nil)
}

// runner calls a hub runner and decodes the answer, for a handler that
// needs the value rather than the response.
func (s *Server) runner(r *http.Request, token *apitoken.Token, fun string, arg []string, kwarg map[string]any) (any, error) {
	res, err := s.callRunner(r.Context(), s.runnerRequest(token, fun, arg, kwarg))
	if err != nil {
		return nil, err
	}
	if !res.Success {
		return nil, errRunner{res.Fun, res.Error}
	}
	return value.DecodeJSON(res.Return)
}

type errRunner struct{ fun, msg string }

func (e errRunner) Error() string { return e.fun + ": " + e.msg }
