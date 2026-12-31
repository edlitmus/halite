package hub

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/halostat/halostat/internal/eventbus"
	"github.com/halostat/halostat/internal/fileserver"
	"github.com/halostat/halostat/internal/pillar"
	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/value"
)

// registerPillarRunner installs `pillar`, which answers what a node
// would be given without asking the node.
func registerPillarRunner(r *Runners) {
	nodeAndEnv := []signature.Param{
		runnerArg("node", signature.String, "The node identifier."),
		runnerOpt("env", signature.String, "", "The environment, default the hub's."),
		runnerOpt("pillarenv", signature.String, "",
			"One pillar environment alone. Unset, every environment's pillar is merged, as a node with no pillarenv receives it."),
	}

	r.Add(
		RunnerModule{
			Reach:   ReachNodes,
			NodeArg: "node",
			Sig: runnerSig("pillar", "show_pillar",
				"The pillar this hub would compile for one node.", "19.2", nodeAndEnv...),
			Fn: func(c *RunnerContext) (any, error) {
				out, err := c.compilePillarFor()
				if err != nil {
					return nil, err
				}
				return out.Pillar, nil
			},
		},
		RunnerModule{
			Reach:   ReachNodes,
			NodeArg: "node",
			Sig: runnerSig("pillar", "show_top",
				"The pillar files the top file selects for one node, in merge order.",
				"19.2", nodeAndEnv...),
			Fn: func(c *RunnerContext) (any, error) {
				out, err := c.compilePillarFor()
				if err != nil {
					return nil, err
				}
				return stringList(out.SLS), nil
			},
		},
		RunnerModule{
			Reach: ReachEstate,
			Sig: runnerSig("pillar", "clear_cache",
				"Drop the hub's compiled-pillar cache.", "19.2"),
			Pending: "the phase that gives the hub a compiled-pillar cache; today it " +
				"compiles on every request, so there is nothing to clear (SPEC section 12.8)",
		},
	)
}

// registerCacheRunner installs `cache`, which reads and drops what the
// hub holds about a node.
func registerCacheRunner(r *Runners) {
	r.Add(
		RunnerModule{
			Reach:   ReachNodes,
			NodeArg: "node",
			Sig: runnerSig("cache", "grains",
				"The grains this hub last received from a node, or from every node "+
					"when none is named.", "19.2",
				runnerOpt("node", signature.String, "", "One node, or every node."),
			),
			Fn: func(c *RunnerContext) (any, error) {
				if node := c.arg("node"); node != "" {
					return c.Server.cachedNode(node)
				}
				// Every node in one answer, because the alternative is
				// a round trip per node and an estate is not small.
				known, err := c.Server.nodes().Known()
				if err != nil {
					return nil, err
				}
				out := value.NewMap(len(known))
				for _, id := range known {
					// Every node in the caller's scope, not every node
					// (issue 321, M-56).
					if !c.Visible(id) {
						continue
					}
					entry, err := c.Server.cachedNode(id)
					if err != nil {
						// One unreadable record must not hide the
						// rest, and must not be silently dropped
						// either.
						c.Server.warn("skipping a node whose cached data is unreadable",
							"node_id", id, "error", err.Error())
						continue
					}
					out.Set(id, entry)
				}
				return out, nil
			},
		},
		RunnerModule{
			Reach:   ReachNodes,
			NodeArg: "node",
			Sig: runnerSig("cache", "clear_grains",
				"Forget one node's cached grains, so the next match on a grain "+
					"waits for the node to push again.", "19.2",
				runnerArg("node", signature.String, "The node identifier."),
			),
			Fn: func(c *RunnerContext) (any, error) {
				if err := c.Server.nodes().Delete(c.arg("node")); err != nil {
					return nil, err
				}
				return true, nil
			},
		},
		RunnerModule{
			Reach: ReachEstate,
			Sig: runnerSig("cache", "clear_all",
				"Forget every node's cached grains. The mine is cleared with "+
					"`cache.clear_mine`, which names the node.", "19.2"),
			Fn: func(c *RunnerContext) (any, error) {
				known, err := c.Server.nodes().Known()
				if err != nil {
					return nil, err
				}
				cleared := 0
				for _, id := range known {
					if err := c.Server.nodes().Delete(id); err != nil {
						return nil, err
					}
					cleared++
				}
				return int64(cleared), nil
			},
		},
		RunnerModule{
			Reach:   ReachNodes,
			NodeArg: "node",
			Sig:     runnerSig("cache", "pillar", "One node's cached pillar.", "19.2"),
			Pending: "the phase that gives the hub a compiled-pillar cache; `pillar.show_pillar` compiles it now (SPEC section 12.8)",
		},
		RunnerModule{
			Reach:   ReachNodes,
			NodeArg: "node",
			Sig: runnerSig("cache", "mine", "One node's published mine data.", "19.2",
				runnerArg("node", signature.String, "The node identifier."),
			),
			Fn: func(c *RunnerContext) (any, error) {
				data, err := c.Server.mine().Get(c.arg("node"))
				if err != nil {
					return nil, err
				}
				out := value.NewMap(len(data.Functions))
				for _, name := range sortedMineKeys(data.Functions) {
					decoded, err := value.DecodeJSON(data.Functions[name].Data)
					if err != nil {
						decoded = string(data.Functions[name].Data)
					}
					out.Set(name, decoded)
				}
				return out, nil
			},
		},
		RunnerModule{
			Reach:   ReachEstate,
			Sig:     runnerSig("cache", "clear_pillar", "Drop cached pillar.", "19.2"),
			Pending: "the phase that gives the hub a compiled-pillar cache (SPEC section 12.8)",
		},
		RunnerModule{
			Reach:   ReachNodes,
			NodeArg: "node",
			Sig: runnerSig("cache", "clear_mine", "Drop one node's published mine data.", "19.2",
				runnerArg("node", signature.String, "The node identifier."),
			),
			Fn: func(c *RunnerContext) (any, error) {
				if err := c.Server.mine().Delete(c.arg("node"), ""); err != nil {
					return nil, err
				}
				return true, nil
			},
		},
	)
}

// registerFileserverRunner installs `fileserver`, which reports what
// the hub is serving.
func registerFileserverRunner(r *Runners) {
	envParam := runnerOpt("env", signature.String, "base", "The environment.")

	r.Add(
		RunnerModule{
			Reach: ReachHub,
			Sig:   runnerSig("fileserver", "envs", "The environments this hub serves.", "19.2"),
			Fn: func(c *RunnerContext) (any, error) {
				roots, err := c.roots()
				if err != nil {
					return nil, err
				}
				return stringList(roots.Envs()), nil
			},
		},
		RunnerModule{
			Reach: ReachHub,
			Sig:   runnerSig("fileserver", "file_list", "The files in one environment.", "19.2", envParam),
			Fn: func(c *RunnerContext) (any, error) {
				files, err := c.fileList()
				if err != nil {
					return nil, err
				}
				return stringList(files), nil
			},
		},
		RunnerModule{
			Reach: ReachHub,
			Sig:   runnerSig("fileserver", "dir_list", "The directories in one environment.", "19.2", envParam),
			Fn: func(c *RunnerContext) (any, error) {
				files, err := c.fileList()
				if err != nil {
					return nil, err
				}
				seen := map[string]bool{}
				for _, f := range files {
					for dir := path.Dir(f); dir != "." && dir != "/"; dir = path.Dir(dir) {
						seen[dir] = true
					}
				}
				dirs := make([]string, 0, len(seen))
				for dir := range seen {
					dirs = append(dirs, dir)
				}
				sort.Strings(dirs)
				return stringList(dirs), nil
			},
		},
		RunnerModule{
			Reach: ReachHub,
			Sig: runnerSig("fileserver", "symlink_list",
				"The symbolic links in one environment.", "19.2", envParam),
			Pending: "the phase that adds symlink reporting to the roots backend; " +
				"it resolves links today and does not list them (SPEC section 13.5)",
		},
		RunnerModule{
			Reach: ReachHub,
			Sig: runnerSig("fileserver", "update",
				"Fetch every remote file server backend and report what each ref resolved to.", "19.2"),
			Fn: func(c *RunnerContext) (any, error) {
				if c.Server.UpdateFileServer == nil {
					// A hub serving only `roots` reads the filesystem
					// and has nothing to fetch. Said plainly rather
					// than reported as a success that did nothing.
					return nil, errors.New("this hub serves only the roots backend, which reads " +
						"the filesystem and has nothing to fetch")
				}
				return c.Server.UpdateFileServer(c.Ctx)
			},
		},
		RunnerModule{
			Reach:   ReachHub,
			Sig:     runnerSig("fileserver", "clear_cache", "Drop a remote backend's cache.", "19.2"),
			Pending: "phase 5, with gitfs and s3fs (SPEC section 13.2)",
		},
		RunnerModule{
			Reach:   ReachHub,
			Sig:     runnerSig("fileserver", "lock", "Take a remote backend's update lock.", "19.2"),
			Pending: "phase 5, with gitfs and s3fs (SPEC section 13.2)",
		},
		RunnerModule{
			Reach:   ReachHub,
			Sig:     runnerSig("fileserver", "clear_lock", "Release a remote backend's update lock.", "19.2"),
			Pending: "phase 5, with gitfs and s3fs (SPEC section 13.2)",
		},
		RunnerModule{
			Reach:   ReachHub,
			Sig:     runnerSig("fileserver", "versions", "The revision each backend is serving.", "19.2"),
			Pending: "phase 5, with gitfs and s3fs (SPEC section 13.2)",
		},
	)
}

// hubOwnedEventRoots are the namespaces only the hub writes: a job's and
// a run's lifecycle, and a webhook delivery the API verified. They name
// no node, so a scope cannot be asked of them.
var hubOwnedEventRoots = []string{"halostat/job/", "halostat/run/", "halostat/hook/"}

// eventSendWithinScope refuses, for a caller whose event.send scope is
// not everything, a tag about a node outside that scope, and a tag in a
// namespace the hub owns.
//
// The tag is what a reaction matches on and what every reader of the bus
// takes as fact. A caller granted event.send against `web*` could send
// `halostat/node/db1/start`, `halostat/key/db1/revoked` or
// `halostat/job/<jid>/ret/db1`, and a reaction matching it ran with the
// reactor's principal against db1 (finding 81 of the 2026-12-10 audit,
// DIVERGENCE 5.912). A caller whose scope is everything is the hub's
// operator, and may still send any tag.
func eventSendWithinScope(c *RunnerContext, tag string) error {
	if c.Scope.Everything() {
		return nil
	}
	if node := eventbus.NodeOf(&eventbus.Event{Tag: tag}); node != "" && !c.Visible(node) {
		return fmt.Errorf("%q is about %s, which is outside what %s may send events about", tag, node, c.Principal)
	}
	for _, root := range hubOwnedEventRoots {
		if strings.HasPrefix(tag, root) {
			return fmt.Errorf("%q is in %s, which only the hub writes; a caller whose scope is not '*' may not send it",
				tag, root)
		}
	}
	return nil
}

// registerEventRunner installs `event`, which puts a record on the bus
// and reads records back off it.
func registerEventRunner(r *Runners) {
	r.Add(
		RunnerModule{
			Reach: ReachHub,
			Sig: runnerSig("event", "send", "Put an event on this hub's bus.", "19.2",
				runnerArg("tag", signature.String, "The tag, rooted at halostat/."),
				runnerOpt("data", signature.Map, nil, "The payload."),
			),
			Fn: func(c *RunnerContext) (any, error) {
				if _, err := c.bus(); err != nil {
					return nil, err
				}
				tag := c.arg("tag")
				if err := eventbus.ValidTag(tag); err != nil {
					return nil, err
				}
				if c.OnBehalfOf != nil && isHookTag(tag) {
					return nil, fmt.Errorf("%s acts here for %s, and %q is a webhook delivery's tag; "+
						"halostat/hook/ is written by the API for a delivery it verified, "+
						"never by an operator through it (issue 649)", c.Principal, c.OnBehalfOf.Principal, tag)
				}
				if err := eventSendWithinScope(c, tag); err != nil {
					return nil, err
				}
				data, err := eventData(c.Args)
				if err != nil {
					return nil, err
				}
				// The principal is recorded rather than trusted from
				// the payload: a reaction that fires on this tag will
				// be asked who caused it, and the answer has to come
				// from the connection, not from the body.
				//
				// Through the API the connection is the API, so the
				// operator it acts for is recorded beside it, from the
				// delegation the hub accepted (checkDelegation) and
				// never from the body: a payload's own `_on_behalf_of`
				// is removed, or a direct caller could write one and be
				// read as an operator it is not. `_principal` stays the
				// certificate, which is what it has always meant, so a
				// reaction that already compares it is not changed
				// (issue 649).
				data["_principal"] = c.Principal
				delete(data, "_on_behalf_of")
				if c.OnBehalfOf != nil {
					data["_on_behalf_of"] = c.OnBehalfOf.Principal
				}
				offset, err := c.Server.publish(tag, "", string(c.JID), data)
				if err != nil {
					return nil, err
				}
				out := value.NewMap(2)
				out.Set("tag", tag)
				out.Set("offset", offset)
				return out, nil
			},
		},
		RunnerModule{
			Reach: ReachNodes,
			Sig: runnerSig("event", "replay",
				"Read events already on the bus, from an offset.", "19.2",
				runnerOpt("tag", signature.String, "halostat/**", "A tag glob, or a comma list of them."),
				runnerOpt("from", signature.String, "earliest", "earliest, latest, or an offset."),
				runnerOpt("limit", signature.Int, 100, "How many events at most."),
			),
			Fn: func(c *RunnerContext) (any, error) {
				bus, err := c.bus()
				if err != nil {
					return nil, err
				}
				events, next, err := c.readVisible(bus, c.arg("from"), tagGlobs(c.arg("tag")), c.argInt("limit"))
				if err != nil {
					return nil, err
				}
				return eventPage(events, next)
			},
		},
		RunnerModule{
			Reach: ReachNodes,
			Sig: runnerSig("event", "listen",
				"Wait for events on the bus and return what arrived.", "19.2",
				runnerOpt("tag", signature.String, "halostat/**", "A tag glob, or a comma list of them."),
				runnerOpt("timeout", signature.Duration, "30s", "How long to wait for the first event."),
				runnerOpt("limit", signature.Int, 100, "How many events at most."),
			),
			Fn: func(c *RunnerContext) (any, error) {
				bus, err := c.bus()
				if err != nil {
					return nil, err
				}
				globs := tagGlobs(c.arg("tag"))
				limit := c.argInt("limit")
				// From latest, not earliest: `listen` means "what
				// happens next", and starting at the beginning of the
				// log would return history and call it an arrival.
				from := "latest"
				deadline := time.NewTimer(c.argDuration("timeout"))
				defer deadline.Stop()
				for {
					wake := bus.Wait()
					events, next, err := bus.Read(from, globs, limit)
					if err != nil {
						return nil, err
					}
					// Only what the caller may see counts as an arrival:
					// an event about a node outside its scope neither
					// answers nor ends the wait.
					if events = c.visibleEvents(events); len(events) > 0 {
						return eventPage(events, next)
					}
					from = next
					select {
					case <-wake:
					case <-deadline.C:
						return eventPage(nil, next)
					case <-c.Ctx.Done():
						return nil, c.Ctx.Err()
					}
				}
			},
		},
	)
}

// cachedNode is what the hub holds about one node.
func (s *Server) cachedNode(id string) (*value.Map, error) {
	// Get reports a node it holds nothing about as ErrUnknownNode. It
	// used to report it as no data and no error, and this function
	// dereferenced the nil for any node the hub had not heard from --
	// which is a panic rather than a diagnostic, and is why the
	// contract changed rather than this line.
	data, err := s.nodes().Get(id)
	if err != nil {
		return nil, err
	}
	out := value.NewMap(3)
	grains, err := value.DecodeJSON(data.Grains)
	if err != nil {
		return nil, fmt.Errorf("the cached grains for %s will not decode: %w", data.NodeID, err)
	}
	out.Set("grains", grains)
	out.Set("last_seen", data.LastSeen.UTC().Format(time.RFC3339))
	if data.Version != "" {
		out.Set("version", data.Version)
	}
	return out, nil
}

// ---- shared helpers ----

func (c *RunnerContext) argDuration(name string) time.Duration {
	v, ok := c.Args.Get(name)
	if !ok || v == nil {
		return 30 * time.Second
	}
	if d, ok := v.(time.Duration); ok {
		return d
	}
	d, err := time.ParseDuration(value.KeyString(v))
	if err != nil {
		return 30 * time.Second
	}
	return d
}

func (c *RunnerContext) bus() (*eventbus.Bus, error) {
	if c.Server.Events == nil {
		return nil, fmt.Errorf("this hub keeps no event bus")
	}
	return c.Server.Events, nil
}

func (c *RunnerContext) roots() (*fileserver.Roots, error) {
	if c.Server.Files == nil {
		return nil, fmt.Errorf("this hub serves no state tree")
	}
	return c.Server.Files, nil
}

func (c *RunnerContext) fileList() ([]string, error) {
	roots, err := c.roots()
	if err != nil {
		return nil, err
	}
	files, err := roots.List(c.arg("env"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

func (c *RunnerContext) compilePillarFor() (*pillar.Compiled, error) {
	if c.Server.Pillar == nil {
		return nil, fmt.Errorf("this hub compiles no pillar")
	}
	node := c.arg("node")
	data, err := c.Server.nodes().Get(node)
	if err != nil {
		// The message used to be attached to every error from here,
		// which read as though it explained the common case and did
		// not: absence was not an error at all, so the pillar of a node
		// that had never connected panicked the hub on the next line
		// instead. It now fires on the case it describes.
		if errors.Is(err, ErrUnknownNode) {
			return nil, fmt.Errorf("%w; its pillar cannot be compiled the way it would "+
				"receive it until then", err)
		}
		return nil, err
	}
	grains := value.NewMap(0)
	if len(data.Grains) > 0 {
		decoded, err := value.DecodeJSON(data.Grains)
		if err != nil {
			return nil, fmt.Errorf("the cached grains for %s will not decode: %w", node, err)
		}
		if m, ok := decoded.(*value.Map); ok {
			grains = m
		}
	}
	env := c.arg("env")
	if env == "" {
		env = "base"
	}
	// As a node with no `pillarenv` receives it, every environment
	// merged, unless the caller names one. DIVERGENCE 5.288.
	all := true
	if pe := c.arg("pillarenv"); pe != "" {
		env, all = pe, false
	}
	compiled, _, err := c.Server.compilePillar(node, env, all, grains)
	return compiled, err
}

// eventData reads the `data` argument as the payload map.
func eventData(args *value.Map) (map[string]any, error) {
	raw, ok := args.Get("data")
	if !ok || raw == nil {
		return map[string]any{}, nil
	}
	switch m := raw.(type) {
	case *value.Map:
		out := make(map[string]any, m.Len())
		for _, e := range m.Entries() {
			out[value.KeyString(e.Key)] = e.Val
		}
		return out, nil
	case map[string]any:
		return m, nil
	case string:
		// A payload typed on a command line arrives as one JSON string.
		var out map[string]any
		if err := json.Unmarshal([]byte(m), &out); err != nil {
			return nil, fmt.Errorf("the data argument is neither a mapping nor JSON: %w", err)
		}
		return out, nil
	}
	return nil, fmt.Errorf("the data argument is a mapping, not %s", value.TypeName(raw))
}

// isHookTag reports whether a tag is in the namespace the API writes a
// verified webhook delivery to (SPEC 17.1, `halostat/hook/<path>`).
//
// The hub refuses one from a delegated `event.send`. A delivery reaches
// the hub as the API's own call with no delegation, carrying
// `_principal: cert:CN=api`; an operator's `event.send` through the API
// carried exactly the same, so an operator granted `event.send` could
// put `halostat/hook/github/push` on the bus and nothing told it from a
// delivery the API had verified (DIVERGENCE 5.582, "Not changed"). With
// the operator now recorded as `_on_behalf_of` a careful reaction could
// tell, but a reaction that matches the tag and nothing else, which is
// what the handbook's examples do, could not. A direct caller is not
// refused: its `_principal` is its own certificate, never the API's.
func isHookTag(tag string) bool {
	return tag == "halostat/hook" || strings.HasPrefix(tag, "halostat/hook/")
}

func tagGlobs(spec string) []string {
	var out []string
	for _, part := range strings.Split(spec, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// eventPage is the shape both `replay` and `listen` return: the records
// and where to carry on from.
func eventPage(events []eventbus.Event, next string) (any, error) {
	list := make([]any, 0, len(events))
	for i := range events {
		encoded, err := json.Marshal(events[i])
		if err != nil {
			return nil, err
		}
		decoded, err := value.DecodeJSON(encoded)
		if err != nil {
			return nil, err
		}
		list = append(list, decoded)
	}
	out := value.NewMap(2)
	out.Set("events", list)
	out.Set("next", next)
	return out, nil
}

// replayScanCap is how many events one `event.replay` call will read looking
// for ones its caller may see. A caller scoped to a few nodes on a bus that is
// nearly all about others would otherwise make one call scan the whole log;
// past the cap it is handed what it has and the offset to carry on from.
const replayScanCap = 10000

// readVisible reads up to limit events the caller may see, and where to carry
// on from.
//
// The scope filter used to run on a page the bus had already cut at `limit`,
// so a caller bound to `web*` asking for ten events on a bus whose next ten
// were about `db1` was handed an empty page with a `next` offset: a page that
// is well formed, says nothing wrong, and reads as the end of the log to a
// caller that stops on an empty one (DIVERGENCE 5.525).
//
// A short read is the bus saying it has nothing more, and ends the scan. A
// full one that was filtered down is asked again for what is still wanted,
// from where it stopped, which is why `next` is the offset after the last
// event read and not the last one returned.
func (c *RunnerContext) readVisible(bus *eventbus.Bus, from string, globs []string, limit int) ([]eventbus.Event, string, error) {
	if limit <= 0 {
		limit = 200
	}
	var out []eventbus.Event
	next := from
	for scanned := 0; len(out) < limit && scanned < replayScanCap; {
		want := limit - len(out)
		events, after, err := bus.Read(next, globs, want)
		if err != nil {
			return nil, "", err
		}
		out = append(out, c.visibleEvents(events)...)
		next = after
		scanned += len(events)
		if len(events) < want {
			break
		}
	}
	return out, next, nil
}

// visibleEvents keeps the events the caller may see: one about a node
// outside its scope is dropped, as the API's event stream drops it, by
// the same eventbus.NodeOf. One about no node is kept, except a job's and a
// run's, which carry arguments and are judged by what they are about, by the
// same eventbus.SubjectOf and the same verdict as the API's stream (issue
// 886). This used to keep a job's creation for every caller.
func (c *RunnerContext) visibleEvents(events []eventbus.Event) []eventbus.Event {
	reader := eventbus.Reader{
		Everything: c.Scope.Everything(),
		Node:       c.Visible,
		Made: func(principal, onBehalfOf string) bool {
			return principal == c.Principal && onBehalfOf == actingFor(c.OnBehalfOf)
		},
	}
	out := events[:0:0]
	for i := range events {
		if node := eventbus.NodeOf(&events[i]); node != "" {
			if c.Visible(node) {
				out = append(out, events[i])
			}
			continue
		}
		if subject, judged := eventbus.SubjectOf(&events[i]); judged && !subject.VisibleTo(reader) {
			continue
		}
		out = append(out, events[i])
	}
	return out
}
