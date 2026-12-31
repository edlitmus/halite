// Package config loads halostat's configuration and translates a Salt
// configuration into it.
//
// The compatibility shim of SPEC sections 2.3 and 28.3 lives here. It is a
// table, it emits one warning per translated key per process start, and it
// carries a removal date. It is a defined, dated, removable surface, not
// an exception to the lexicon policy.
//
// One key is refused rather than translated. `auto_accept: True` has no
// equivalent and no configuration key produces it, because silently
// reproducing it would undo the enrollment rules of SPEC section 7.3.
package config

import (
	"fmt"
	"sort"
	"strings"

	"github.com/halostat/halostat/internal/value"
)

// ShimRemovalVersion is the release in which the compatibility shim goes
// away. A shim without a removal date is permanent; SPEC section 33
// question 2 asks for the date, and this is the placeholder that makes the
// question visible in the code rather than only in the document.
const ShimRemovalVersion = "2.0.0"

// Rename is one Salt configuration key and what it becomes.
type Rename struct {
	Salt     string
	Halostat string
	// Note explains a translation that is not a plain rename.
	Note string
}

// Refusal is a Salt key the shim declines to translate.
type Refusal struct {
	Salt   string
	Reason string
}

// aclNote is what a Salt ACL key gets instead of a rename. It grants
// nothing, and saying otherwise is how an operator ends up with a hub
// that refuses everybody and a log that says the work was done.
const aclNote = "not translated: it is kept under legacy_acl, which is never consulted and grants nothing; " +
	"write the rules in the policy file by hand (docs/from-salt.md, Step 2)"

// renames is the mapping table. Both the shim and the generated
// documentation read it, so they cannot drift apart.
var renames = []Rename{
	{Salt: "master", Halostat: "hub"},
	{Salt: "master_port", Halostat: "hub_port"},
	{Salt: "master_finger", Halostat: "hub_fingerprint"},
	{Salt: "master_type", Halostat: "hub_type"},
	{Salt: "master_alive_interval", Halostat: "hub_alive_interval"},
	{Salt: "master_tries", Halostat: "hub_tries"},
	{Salt: "gpg_keydir", Halostat: "gpg_home"},
	{Salt: "id", Halostat: "node_id"},
	{Salt: "minion_id_caching", Halostat: "node_id_caching"},
	{Salt: "minion_id_lowercase", Halostat: "node_id_lowercase"},
	{Salt: "minion_id_remove_domain", Halostat: "node_id_remove_domain"},
	{Salt: "minion_data_cache", Halostat: "node_data_cache"},
	{Salt: "state_whitelist", Halostat: "state_allowlist"},
	{Salt: "state_blacklist", Halostat: "state_denylist"},
	{Salt: "gitfs_saltenv_whitelist", Halostat: "gitfs_env_allowlist"},
	{Salt: "gitfs_saltenv_blacklist", Halostat: "gitfs_env_denylist"},
	{Salt: "saltenv", Halostat: "env", Note: "saltenv remains a permanent alias in templates and targeting"},
	{Salt: "environment", Halostat: "env"},
	{Salt: "saltenv_whitelist", Halostat: "env_allowlist"},
	{Salt: "saltenv_blacklist", Halostat: "env_denylist"},
	{Salt: "minion_blackout", Halostat: "quiesce"},
	{Salt: "minion_blackout_whitelist", Halostat: "quiesce_allowlist"},
	{Salt: "syndic_master", Halostat: "relay_upstream"},
	{Salt: "syndic_master_port", Halostat: "relay_upstream_port"},
	{Salt: "order_masters", Halostat: "accept_relays"},
	// The six keys that map onto `policy` are not renamed at all: ApplyShim
	// parks them under `legacy_acl`, which nothing reads (see InertKeys),
	// and the operator writes the policy. Four of these notes used to say
	// "translated into RBAC rules; review the result", printed at every
	// process start and by doctor, about a translation that does not
	// exist. A note here is the one line an operator sees about the key,
	// so it says where the key went and what is left to do.
	{Salt: "publisher_acl", Halostat: "policy", Note: aclNote},
	{Salt: "publisher_acl_blacklist", Halostat: "policy", Note: aclNote},
	{Salt: "external_auth", Halostat: "policy", Note: aclNote},
	{Salt: "peer", Halostat: "policy", Note: aclNote + "; peer access is deny by default"},
	{Salt: "peer_run", Halostat: "policy", Note: aclNote + "; peer access is deny by default"},
	{Salt: "client_acl", Halostat: "policy", Note: aclNote},
	{Salt: "master_job_cache", Halostat: "job_cache"},
	{Salt: "cachedir", Halostat: "cache_dir"},
	{Salt: "pki_dir", Halostat: "pki_dir"},
	{Salt: "sock_dir", Halostat: "socket_dir"},
	{Salt: "conf_file", Halostat: "config_file"},
	{Salt: "jinja_trim_blocks", Halostat: "template_trim_blocks"},
	{Salt: "jinja_lstrip_blocks", Halostat: "template_lstrip_blocks"},
	{Salt: "renderer", Halostat: "renderer"},
	{Salt: "top_file_merging_strategy", Halostat: "top_file_merging_strategy"},
	{Salt: "pillar_source_merging_strategy", Halostat: "pillar_source_merging_strategy"},
	{Salt: "pillar_merge_lists", Halostat: "pillar_merge_lists"},
	{Salt: "pillar_opts", Halostat: "pillar_opts"},
	{Salt: "log_level_logfile", Halostat: "log_level_file"},
	{Salt: "hash_type", Halostat: "hash_type"},
	{Salt: "fileserver_backend", Halostat: "fileserver_backend"},
	{Salt: "file_roots", Halostat: "file_roots"},
	{Salt: "pillar_roots", Halostat: "pillar_roots"},
	{Salt: "ext_pillar", Halostat: "ext_pillar"},
	{Salt: "nodegroups", Halostat: "nodegroups"},
	{Salt: "mine_functions", Halostat: "mine_functions"},
	{Salt: "mine_interval", Halostat: "mine_interval"},
	{Salt: "schedule", Halostat: "schedule"},
	{Salt: "beacons", Halostat: "beacons"},
	{Salt: "reactor", Halostat: "reactor"},
	{Salt: "grains", Halostat: "grains"},
	{Salt: "returner", Halostat: "returner"},
	{Salt: "startup_states", Halostat: "startup_states"},
	{Salt: "failhard", Halostat: "failhard"},
	{Salt: "test", Halostat: "test"},
}

// refusals are the keys the shim declines to be helpful about.
var refusals = []Refusal{
	{
		Salt: "auto_accept",
		Reason: "halostat has no equivalent and no configuration key produces one. " +
			"Set enrollment_mode to token or attested, both of which are accountable. SPEC section 7.3.",
	},
	{
		Salt:   "open_mode",
		Reason: "there is no unauthenticated mode. SPEC section 6.1.",
	},
	{
		Salt:   "transport",
		Reason: "the transport is HTTP/2 over mutual TLS 1.3 and is not configurable. SPEC section 6.1.",
	},
	{
		Salt:   "permissive_pki_access",
		Reason: "key material modes are fixed. SPEC section 7.1.",
	},
}

// Renames returns the mapping table, sorted. Only the tests read it: the
// migration report and the generated docs take the translations from
// ApplyShim's result. This comment used to say otherwise.
func Renames() []Rename {
	out := make([]Rename, len(renames))
	copy(out, renames)
	sort.Slice(out, func(i, j int) bool { return out[i].Salt < out[j].Salt })
	return out
}

var renameIndex = func() map[string]Rename {
	m := make(map[string]Rename, len(renames))
	for _, r := range renames {
		m[r.Salt] = r
	}
	return m
}()

var refusalIndex = func() map[string]Refusal {
	m := make(map[string]Refusal, len(refusals))
	for _, r := range refusals {
		m[r.Salt] = r
	}
	return m
}()

// ShimResult records what the shim did to one configuration.
type ShimResult struct {
	// Translated maps each Salt key that was renamed to its new name.
	Translated []Rename
	// Refused lists keys the shim declined to honour.
	Refused []Refusal
	// Unknown lists keys that are neither halostat keys nor in the table.
	Unknown []string
}

// Warnings renders the result as the deprecation lines the process emits
// once at start.
func (s ShimResult) Warnings() []string {
	var out []string
	for _, r := range s.Translated {
		msg := fmt.Sprintf("configuration key %q is the Salt name; halostat calls it %q. The compatibility shim is removed in %s.",
			r.Salt, r.Halostat, ShimRemovalVersion)
		if r.Note != "" {
			msg += " " + r.Note + "."
		}
		out = append(out, msg)
	}
	for _, u := range s.Unknown {
		out = append(out, fmt.Sprintf("configuration key %q is not recognised and was ignored", u))
	}
	return out
}

// Err reports the refusals as an error, since a refused key means the
// operator asked for something the design does not provide and must be
// told rather than have it silently dropped.
func (s ShimResult) Err() error {
	if len(s.Refused) == 0 {
		return nil
	}
	var b strings.Builder
	b.WriteString("this configuration uses keys halostat refuses to translate:")
	for _, r := range s.Refused {
		fmt.Fprintf(&b, "\n  %s: %s", r.Salt, r.Reason)
	}
	return fmt.Errorf("%s", b.String())
}

// ApplyShim rewrites Salt configuration keys into halostat's names, in
// place on a copy, and reports what it did. A key already in halostat's
// vocabulary passes through untouched.
//
// A key that maps onto `policy` is not merged into the RBAC policy here:
// that translation needs review, so the shim records the key under
// `legacy_acl`, where nothing reads it. This comment used to say the
// migration tool of SPEC section 28.5 produces a draft policy from it;
// it does not, and `halostat-hub migrate` only reports each key. The
// operator writes the policy.
func ApplyShim(in *value.Map, known func(string) bool) (*value.Map, ShimResult) {
	var res ShimResult
	out := value.NewMap(in.Len())
	legacy := value.NewMap(0)

	for _, e := range in.Entries() {
		key, ok := e.Key.(string)
		if !ok {
			out.SetAt(e.Key, e.Val, e.KeyPos, e.ValPos)
			continue
		}

		if r, refused := refusalIndex[key]; refused {
			res.Refused = append(res.Refused, r)
			continue
		}

		// A key halostat already knows wins over a rename that happens to
		// share its spelling, so `file_roots` does not report itself as
		// translated.
		if known != nil && known(key) {
			out.SetAt(e.Key, e.Val, e.KeyPos, e.ValPos)
			continue
		}

		r, renamed := renameIndex[key]
		if !renamed {
			res.Unknown = append(res.Unknown, key)
			out.SetAt(e.Key, e.Val, e.KeyPos, e.ValPos)
			continue
		}
		if r.Halostat == r.Salt {
			out.SetAt(e.Key, e.Val, e.KeyPos, e.ValPos)
			continue
		}

		res.Translated = append(res.Translated, r)
		if r.Halostat == "policy" {
			legacy.SetAt(key, e.Val, e.KeyPos, e.ValPos)
			continue
		}
		if out.Has(r.Halostat) {
			// The halostat spelling was also present; it wins, and the Salt
			// spelling is reported rather than silently dropped.
			continue
		}
		out.SetAt(r.Halostat, e.Val, e.KeyPos, e.ValPos)
	}

	if legacy.Len() > 0 {
		out.Set("legacy_acl", legacy)
	}
	return out, res
}
