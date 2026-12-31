package config

// KeyDoc is the expanded documentation for one setting: which topic it
// belongs to, and what an operator needs to know beyond the one-line
// meaning in the key table.
//
// Kept beside the table rather than in it. The table is a dense list
// that is easy to scan for a name; this is prose, and mixing the two
// made the table unreadable and the prose cramped. An audit requires
// every key to appear here, so a setting cannot be added without being
// explained.
type KeyDoc struct {
	// Group is the topic heading the reference files it under.
	Group string
	// Detail says what the one-liner cannot: when to change it, what it
	// interacts with, and what happens if it is wrong. Empty only where
	// the one-liner is genuinely the whole story.
	Detail string
}

// Group is a topic in the configuration reference, in the order an
// operator meets it rather than alphabetically.
type Group struct {
	Name  string
	Intro string
}

// Groups orders the reference. A key naming a group not listed here is
// an error, so the two cannot drift.
var Groups = []Group{
	{"Identity and connection", `Who a program is and what it talks to. A node dials the hub
and the hub never dials a node, so these are the settings that decide
whether anything talks at all.`},

	{"Filesystem layout", `Where each program keeps its files. The defaults follow the
platform, so most estates set none of these; a packager or an operator
splitting state across filesystems sets all of them.`},

	{"Enrollment and certificates", `How a node gets the certificate it authenticates with, and
how long it lasts. There is no auto-accept in any of them.`},

	{"The tree: states and pillar", `Where the state tree and the pillar tree live, which
environment a run uses, and how sources merge. On a hub these serve the
fleet; on a node they are what a masterless run reads.`},

	{"State runs", `What a state run is allowed to touch and how it behaves when
something fails.`},

	{"Rendering and templates", `The renderer pipeline and the template engine's dialect.
These are the settings that decide whether a tree written for Salt
renders the same way here.`},

	{"The file server", `What the hub serves under salt:// and what it refuses to
serve.`},

	{"The git file server", `Serving a state tree straight out of a git repository, where
a branch is an environment.`},

	{"The S3 file server", `Serving a state tree out of S3 or an S3-compatible service,
with the request signing done in-house.`},

	{"Relays", `A hub that serves its own segment and reports to an upstream
hub as a single client.`},

	{"Agentless mode", `Running against a machine with no agent, over the system
ssh.`},

	{"Grains and the mine", `Facts a node reports about itself, and what it publishes for
other nodes to read.`},

	{"Scheduling and beacons", `Work a node starts on its own: the scheduler that replaces
cron, and the beacons that turn a local condition into an event.`},

	{"Reactors", `Turning an event into a job, on the hub.`},

	{"Extensions", `Functions written in another language, delivered as signed
bundles and run out of process.`},

	{"Returners", `Where a job's answer goes besides the job cache.`},

	{"Targeting and the job cache", `Naming sets of nodes, and how long the record of a job is
kept.`},

	{"Authorization", `Who may ask for what. Deny by default, in one file.`},

	{"The API service", `Settings only halostat-api reads: what it listens on, how long
a token lives, and what it accepts from outside.`},

	{"LDAP and Active Directory", `Authenticating operators against a directory.`},

	{"OpenID Connect", `Authenticating operators against an identity provider.`},

	{"The event bus", `How much of the estate's history the hub keeps.`},

	{"Node execution controls", `What a node will and will not run, and how much of it at
once.`},

	{"Logging and diagnostics", `What each program says about itself.`},
}

// KeyDocs is the expanded documentation, one entry per key in Keys.
//
// Ordered by group in the reference rather than here; this is a map so
// that a key and its documentation are looked up together and neither
// can be silently dropped.
var KeyDocs = map[string]KeyDoc{
	"node_id": {
		Group:  "Identity and connection",
		Detail: "The name this node is known by everywhere: in targeting, in its certificate, in the job cache, and in every event it raises. Set it explicitly on anything whose hostname might change. Salt calls this `id`, and the same value is what `keys accept` names.",
	},
	"node_id_source": {
		Group:  "Identity and connection",
		Detail: "Has no effect. The node always resolves its name in one fixed order: `--id`, `node_id`, `HALOSTAT_NODE_ID`, the `node_id` file under the root, the fully qualified domain name, then the host name. Pinning one source is not built, and neither is the cloud instance ID step of SPEC 7.2, so a value here is read and ignored. To fix the name of a machine that has several plausible ones, set `node_id` (DIVERGENCE 5.94).",
	},
	"node_id_caching": {
		Group:  "Identity and connection",
		Detail: "On by default: the name resolved at first enrollment is written down and reused, so a DHCP lease or a cloud rename cannot silently turn one node into two. Turn it off only for an image that is meant to re-identify on every boot.",
	},
	"node_id_lowercase": {
		Group:  "Identity and connection",
		Detail: "For estates whose hostnames vary in case. Targeting is case-sensitive, so `WEB1` and `web1` are two different nodes without this.",
	},
	"node_id_remove_domain": {
		Group:  "Identity and connection",
		Detail: "Turns `web1.prod.example.com` into `web1`. Convenient and lossy: two machines in different domains can then collide, and the collision looks like one node reconnecting.",
	},
	"hub": {
		Group:  "Identity and connection",
		Detail: "Written as a host, `host:port`, or a URL. Because the connection is always outbound from the node, a node behind NAT needs no inbound rule and no port forwarded. Salt's `master` is accepted as an alias. <!-- lexicon:allow -->",
	},
	"hub_port": {
		Group:  "Identity and connection",
		Detail: "Only read when `hub` names no port. One port carries everything — jobs, returns, files, events — because SPEC 6.1 has a single mutual-TLS listener rather than Salt's separate publish and return ports.",
	},
	"hub_ca_file": {
		Group:  "Identity and connection",
		Detail: "A CA delivered by your own route rather than fetched from the hub. Optional: a node with only `hub_fingerprint` fetches the certificate and checks it against that. Supplying one here does not remove the need for the fingerprint, because a CA this node has not already pinned is one it is being asked to start trusting. Only the certificate in the file whose fingerprint is `hub_fingerprint` is trusted: any other certificate beside it is dropped with a warning, not trusted or kept. Once enrollment succeeds the CA is written into this node's own `pki_dir` and this setting is no longer read. `--ca-file` overrides it.",
	},
	"hub_fingerprint": {
		Group:  "Identity and connection",
		Detail: "Required to enrol. The node fetches the hub's CA and trusts it only if it matches this, so the fingerprint is the whole of the trust decision at first contact — there is no mode that skips it. Deliver it by a route separate from the network the node enrols over; print it on the hub with `halostat-hub keys fingerprint`, named with no node. A node that has already pinned a CA needs none, which is why `connect` and `renew` work without it; when it is set, it must name a CA the node has trusted — one in `ca.crt` or, after a CA rotation, in `ca-retired.crt` — or the node refuses to connect (DIVERGENCE 5.787).",
	},
	"hub_alive_interval": {
		Group:  "Identity and connection",
		Detail: "How often the hub pings down each node's open stream. The hub tells each node this figure when it accepts the stream, and a node that hears nothing at all for three of them ends the stream and reconnects. That is what detects a connection that has stopped carrying traffic without closing: a wedged hub, or a firewall or NAT that dropped it silently. Set on the hub. Before DIVERGENCE 5.869 it was listed as a node setting, which the node never read, and a hub that set it was warned that it was ignored, though it was used.",
	},
	"hub_timeout": {
		Group:  "Identity and connection",
		Detail: "Bounds the one request enrolment makes before it has a CA to verify the hub with: fetching the CA by its fingerprint. It does not bound the stream or the jobs that follow.",
	},
	"hub_tries": {
		Group:  "Identity and connection",
		Detail: "0 means retry for ever, which is what a managed node should do. A finite count is for a one-shot container that should exit rather than sit reconnecting.",
	},
	"hub_type": {
		Group:  "Identity and connection",
		Detail: "`static` uses the first hub in the list; `failover` tries each in turn. Salt's `master_type` with the same meanings. <!-- lexicon:allow -->",
	},
	"listen": {
		Group:  "Identity and connection",
		Detail: "The address the hub or the API binds. Bind to a specific address rather than every interface when the machine has a management network; there is no plaintext mode to fall back to, so this is the whole of the exposure.",
	},
	"pki_dir": {
		Group:  "Filesystem layout",
		Detail: "The root of the certificates and private keys. Each program keeps its own in a directory of its own under it: `<pki_dir>/hub` for the hub and the API (the enrollment CA, which is the most valuable thing in the estate, the hub's certificate, operator certificates) and `<pki_dir>/node` for a node, so a hub and a node on one host cannot overwrite each other's `ca.crt`. `--pki-dir` names this root, not the program's directory. Mode matters: keys are 0600 and the directories 0700. A flat directory from before this layout is moved into place the first time a program starts, keeping each file's owner and mode; see the upgrade note in the changelog.",
	},
	"cache_dir": {
		Group:  "Filesystem layout",
		Detail: "Everything here can be deleted at any time and will be refetched — the cached tree, gitfs mirrors, s3 objects. It is the first thing to point at a larger filesystem. The node's default is `<node cache dir>`, apart from the hub's for the reason `state_dir` gives; nothing is moved into it, since everything in a cache is fetched again.",
	},
	"state_dir": {
		Group:  "Filesystem layout",
		Detail: "Everything here is durable and losing it loses history: the job cache, the event bus, the key store, a relay's spool. Back it up; do not put it on tmpfs. The node's default is a directory of its own, `<node state dir>`, apart from the hub's: the hub runs as a service account that owns `<state dir>`, and the node runs as root and reads back what it keeps here -- its pillar, the record of which signed jobs it has run -- so the node's must be root's and nobody else's. A node that leaves this unset and finds its entries in the old shared directory moves them across the first time it starts, once; one that sets it keeps the directory it names. `halostat-node doctor` warns when the node's directory is not root's or can be written by its group or others.",
	},
	"socket_dir": {
		Group:  "Filesystem layout",
		Detail: "Unix sockets and PID files. On a system with a tmpfs `/run` this is cleared on boot, which is correct.",
	},
	"config_file": {
		Group:  "Filesystem layout",
		Detail: "Set by the loader to whatever file it actually read, so a program can report its own configuration path. Not something to set by hand.",
	},
	"enrollment_mode": {
		Group:  "Enrollment and certificates",
		Detail: "`manual` holds every request until an operator compares the fingerprint and accepts it. `token` admits a node presenting a bootstrap token, for provisioning at scale. `attested` is named and refused; it is not built. There is deliberately no equivalent of Salt's `auto_accept`, which is how estates end up trusting whatever asked.",
	},
	"certificate_lifetime": {
		Group:  "Enrollment and certificates",
		Detail: "A node renews at half of this, and so does the hub's own serving certificate, which the running hub replaces without a restart. A shorter lifetime means more renewals and a smaller window for a stolen key. Renewal is automatic and needs no operator, so this can be short.",
	},
	"key_algorithm": {
		Group:  "Enrollment and certificates",
		Detail: "The algorithm of the keys the hub generates for its enrollment CA, its own certificate and operators. There is one: ECDSA P-384, CNSA 1.0's curve, at the 192-bit security level, FIPS hosts included, and any other value is refused at start. It does not govern the second set of keys: the ML-DSA-87 CA, the hub's ML-DSA-87 certificate and each operator's ML-DSA-87 pair are always ML-DSA-87 (SPEC 7.6). `ecdsa-p256` was accepted until DIVERGENCE 5.789 and is refused now, by name, because a configuration that asks for P-256 was written by somebody who wanted it. A P-256 key that exists is not replaced by this setting: an enrollment CA on P-256 moves with `halostat-hub keys rotate-ca` (SPEC 7.5), a node's key moves at its next renewal, and the hub's own serving key at the hub's next renewal, which a P-256 key makes due at once.",
	},
	"file_roots": {
		Group:  "The tree: states and pillar",
		Detail: "A mapping of environment to an ordered list of directories, searched in order, first match winning. On a hub this is what the fleet fetches; on a node it is what a `--local` run reads. The configuration root is probed for a `state` directory first, so a tree beside the configuration file needs no setting at all.",
	},
	"pillar_roots": {
		Group:  "The tree: states and pillar",
		Detail: "The same shape as `file_roots`, for pillar. Read by the hub when it compiles pillar for the fleet, and by a node compiling its own in masterless mode — so a masterless node sets both.",
	},
	"env": {
		Group:  "The tree: states and pillar",
		Detail: "The environment a run uses when nothing names one. `saltenv` is a permanent alias, not a deprecation. With gitfs, an environment is a branch.",
	},
	"pillarenv": {
		Group:  "The tree: states and pillar",
		Detail: "Unset, a node's pillar merges every environment in `pillar_roots`, each file read from the environment whose top-file heading lists it, as Salt does. Set, only that environment's top file and only entries under its own heading count -- which is how a tree keeps pillar in one environment while states move between several, and how a test environment reads production pillar by accident.",
	},
	"env_allowlist": {
		Group:  "The tree: states and pillar",
		Detail: "Environments a run may name. Empty permits any. Set it when environments come from git branches and anyone can push one.",
	},
	"env_denylist": {
		Group:  "The tree: states and pillar",
		Detail: "The other direction, applied after the allowlist.",
	},
	"top_file_merging_strategy": {
		Group:  "The tree: states and pillar",
		Detail: "How several environments' top files combine. `merge` takes all of them, `same` requires each environment to describe only itself, `merge_all` merges without regard to which environment declared what. A branch's own `top.sls` declares its environment; the branch name does not.",
	},
	"pillar_source_merging_strategy": {
		Group:  "The tree: states and pillar",
		Detail: "How two pillar files setting the same key are reconciled. `smart` is Salt's default behaviour, `recurse` merges mappings deeply, `aggregate` combines lists and mappings, `overwrite` takes the last. Changing this changes what every node's pillar contains, so change it in test first.",
	},
	"pillar_merge_lists": {
		Group:  "The tree: states and pillar",
		Detail: "Whether lists concatenate rather than replace when pillar sources merge. Off by default, matching Salt.",
	},
	"pillar_trusted_grains": {
		Group:  "The tree: states and pillar",
		Detail: "The allowlist of grains a pillar top file may target on. A node controls its own grains, so a node that can name an arbitrary grain in pillar targeting can ask for another node's secrets. Custom grains are excluded by default and adding one is a deliberate act.",
	},
	"pillar_cache_disk": {
		Group:  "The tree: states and pillar",
		Detail: "Keeps the last pillar the hub sent under `<state_dir>/pillar-cache`, sealed with a key derived from the node's private key, and uses it when no hub answers, so a scheduled state run keeps converging through an outage and across a restart during one. It is still a copy of the secrets on that disk, and it is as old as the outage is long. A hub that answers and refuses clears it, as does a revocation. Set this to `false` for a node that must not hold secrets at rest; its state runs that read pillar then fail for as long as the hub is unreachable.",
	},
	"ext_pillar": {
		Group:  "The tree: states and pillar",
		Detail: "External pillar sources, as a list of single-key mappings in Salt's own shape. A source is compiled in rather than loaded from a Python file on the file server; `aws_secrets_manager` is the one this build ships, and a name it does not know is refused at startup rather than contributing nothing in silence. Sources run after the top file, in the order listed, and each sees what the ones before it produced. Two keys in a source's block are the hub's and are not passed to the extension: `fail` (`hard` or `ignore`) and `secret`. `secret` is true unless set false, and says the source's values are masked in state output, logs and `halostat-node pillar items`; `secret: false` is for a source of ordinary data, and is refused on `aws_secrets_manager`, which returns only credentials.",
	},
	"ext_pillar_fail": {
		Group:  "The tree: states and pillar",
		Detail: "`hard` fails the whole compilation when an external source fails, which is the right default: a pillar missing the half that holds the credentials is worse than no pillar, because the run proceeds with it. `ignore` turns the failure into a warning, for a source that is genuinely optional; set it per source with `fail: ignore` inside that source's own block.",
	},
	"render_sandbox": {
		Group:  "The tree: states and pillar",
		Detail: "Moves YAML parsing and template rendering into a child process, which is SPEC 25.4's render sandbox. The parser and the template engine are the largest attacker-adjacent code a node runs and they need no privilege; module dispatch, template loading and gpg decryption stay in the parent. Off by default while the path is new. The node logs what the sandbox actually enforces on this platform when it starts one, and it is never more than it says.",
	},
	"render_sandbox_user": {
		Group:  "The tree: states and pillar",
		Detail: "The unprivileged account the render child runs as. It needs read access to the cached tree and nothing else. A node that is not root cannot drop to it, and says so rather than rendering as root while claiming otherwise. An account that does not exist fails the first render rather than being ignored.",
	},
	"render_sandbox_group": {
		Group:  "The tree: states and pillar",
		Detail: "The group for the render child. Empty takes the account's own primary group.",
	},
	"render_sandbox_require": {
		Group:  "The tree: states and pillar",
		Detail: "A list of the render sandbox controls this node requires: `identity`, the child running as `render_sandbox_user`, and `network`, the child seeing no network interface up. Each is checked against what the child reports about itself after it starts, not against what was asked for. A requirement that is not met refuses every render with the reason, and the node says so at startup and in `doctor`; it still starts and takes jobs, because a node that will not start cannot be reached to fix this. `identity` needs a node running as root with an account configured; `network` is available on Linux only. Setting this with `render_sandbox` off refuses every render, rather than rendering in this process unchecked.",
	},
	"state_allowlist": {
		Group:  "State runs",
		Detail: "SLS names a run may include, as globs. Empty permits any. This is the control that keeps an operator with `state.apply` from applying anything in the tree, and it is enforced beside the policy's own `allow_sls`.",
	},
	"state_denylist": {
		Group:  "State runs",
		Detail: "Applied after the allowlist, for carving one dangerous SLS out of a permitted set. It ignores case, because a tree on a file system that folds case loads `secret/x.sls` for `Secret.x`; the allowlist does not. A name is matched in its one dotted spelling (`secret.x`); `secret/x`, `secret..x` and other spellings of it are refused before either list is consulted, so a denied SLS cannot be reached by writing it differently.",
	},
	"startup_states": {
		Group:  "State runs",
		Detail: "What a node runs when it starts: `highstate`, or `sls`/`top` with the names to run. Off by default. Turning it on means a reboot converges the machine, which is usually what you want and is occasionally a surprise at 3am.",
	},
	"failhard": {
		Group:  "State runs",
		Detail: "Stops the whole run at the first failure rather than continuing to the states that did not depend on it. Per-state `failhard` overrides this.",
	},
	"test": {
		Group:  "State runs",
		Detail: "Makes every run a dry run unless something explicitly asks for a real one. Useful while a tree is being written; dangerous to leave on, because a converged-looking estate is not converging.",
	},
	"renderer": {
		Group:  "Rendering and templates",
		Detail: "The pipeline each SLS goes through, as `jinja|yaml`. A per-file shebang overrides it. Add `gpg` — `jinja|yaml|gpg` — to decrypt pillar values in place.",
	},
	"undefined": {
		Group:  "Rendering and templates",
		Detail: "`strict` makes an undefined name an error; `permissive` renders it as empty, which is Jinja's default and is how a typo in a pillar key becomes a state that quietly does nothing. Prefer strict.",
	},
	"yaml_bool_11": {
		Group:  "Rendering and templates",
		Detail: "Resolves `yes`, `no`, `on`, and `off` as booleans, as PyYAML does — and therefore as Salt does, which is why it is **on** by default: an existing tree depends on it, and a `enabled: no` that quietly became the string \"no\" would be true everywhere it is tested. Every such scalar also produces a warning naming the file and line, so a tree can be audited without changing behaviour first; `yaml_bool_11: false` is what you set afterwards, and it switches to YAML 1.2 semantics where a Norwegian country code of `no` stays a string. The single letters `y` and `n` are **not** resolved, although SPEC 10.1.3's table lists them: PyYAML's resolver does not match them either, so honouring the table would make `name: n` a boolean here and a string in Salt. SPEC 10.1.3.",
	},
	"template_trim_blocks": {
		Group:  "Rendering and templates",
		Detail: "Jinja's `trim_blocks`. Matches whatever the tree was written against; changing it changes whitespace in every rendered file.",
	},
	"template_lstrip_blocks": {
		Group:  "Rendering and templates",
		Detail: "Jinja's `lstrip_blocks`, with the same caution.",
	},
	"random_seed": {
		Group:  "Rendering and templates",
		Detail: "`deterministic` seeds template randomness per node and per template, so a highstate rendered twice is byte-identical and `--test` means something. The seed is keyed by `template-random.key` in `pki_dir`, made on the first render, so nobody without that file can compute what a template drew (DIVERGENCE 5.799); a process that cannot read it draws differently every run and logs why. `nondeterministic` restores Salt's behaviour, where a random value differs on every render and every run reports changes.",
	},
	"regex_engine": {
		Group:  "Rendering and templates",
		Detail: "`re2` is the only engine until the backtracking one of SPEC 10.4 ships. A pattern re2 cannot compile — a backreference, a lookaround — is refused by name rather than silently not matching.",
	},
	"gpg_binary": {
		Group:  "Rendering and templates",
		Detail: "The `gpg` executable the gpg renderer drives. Named rather than linked, so the estate gets its operating system's gpg patching.",
	},
	"gpg_home": {
		Group:  "Rendering and templates",
		Detail: "`GNUPGHOME` for decryption. Set it explicitly for a service account: relying on the environment's means the key that gets used depends on who started the process.",
	},
	"gpg_timeout": {
		Group:  "Rendering and templates",
		Detail: "Bounds one decryption. A gpg waiting on a pinentry that will never come is the failure this catches.",
	},
	"fileserver_backend": {
		Group:  "The file server",
		Detail: "An ordered list, searched in order: `roots`, `git`/`gitfs`, `s3`/`s3fs`. First match wins, so `roots` first lets a local file override what the repository serves.",
	},
	"fileserver_follow_symlinks": {
		Group:  "The file server",
		Detail: "Follows symlinks inside a served root. Never outside one — a link pointing out of the tree is refused whatever this says, because otherwise `salt://` reads the whole filesystem.",
	},
	"file_ignore_regex": {
		Group:  "The file server",
		Detail: "Paths the server hides, as regular expressions. Use it for the `.git` directory and for editor droppings, not as a security control: a path that must not be served should not be in the tree.",
	},
	"file_ignore_glob": {
		Group:  "The file server",
		Detail: "The same, as globs, which is usually the readable form. They are Salt's fnmatch globs, matched against the path relative to the root and against the base name: `*` and `?` match `/` too, so `secrets/*` hides everything below `secrets/`, not only its first level. Sets are `[abc]` and `[!abc]`.",
	},
	"gitfs_remotes": {
		Group:  "The git file server",
		Detail: "The repositories to serve. Each may be a URL or a mapping carrying its own root, base branch, and credentials. Cloned as a bare mirror and fetched on an interval.",
	},
	"gitfs_root": {
		Group:  "The git file server",
		Detail: "A subdirectory inside each repository to serve as the tree root, for a repository that holds the states under `salt/` alongside other things.",
	},
	"gitfs_ref_types": {
		Group:  "The git file server",
		Detail: "Whether branches, tags, or both become environments. Tags are immutable, which makes them the honest choice for a release; branches are what most estates use.",
	},
	"gitfs_keyring": {
		Group:  "The git file server",
		Detail: "The GnuPG home holding the keys a signed ref must be signed by. Verification with no keyring is refused rather than falling back to the hub user's own keyring, which would trust whatever that user happens to trust.",
	},
	"gitfs_update_interval": {
		Group:  "The git file server",
		Detail: "How often the hub fetches. 0 fetches only when something asks, which is right for a repository that is pushed rarely and wrong for one an operator expects to poll.",
	},
	"gitfs_cache_dir": {
		Group:  "The git file server",
		Detail: "Where the bare mirrors and the materialised trees live. Discardable; deleting it costs a refetch.",
	},
	"gitfs_env_allowlist": {
		Group:  "The git file server",
		Detail: "Which refs become environments. Set it when anyone can push a branch, or every feature branch becomes an environment the fleet can be pointed at.",
	},
	"gitfs_env_denylist": {
		Group:  "The git file server",
		Detail: "Applied after the allowlist.",
	},
	"gitfs_base": {
		Group:  "The git file server",
		Detail: "The branch that becomes the `base` environment: `main`, or whatever the repository calls its default branch.",
	},
	"gitfs_verify_signatures": {
		Group:  "The git file server",
		Detail: "A control rather than a log line: a ref whose tip is not signed by a key in the keyring is not served at all, rather than served with a warning. This is what makes the tree's provenance a property of the estate rather than of the repository host.",
	},
	"s3_buckets": {
		Group:  "The S3 file server",
		Detail: "The buckets to serve, as names or as mappings carrying a prefix, a region, and an environment. A prefix is how one bucket holds several environments.",
	},
	"s3_region": {
		Group:  "The S3 file server",
		Detail: "Used for any bucket that names none. Endpoints are derived from it and the partition rather than configured.",
	},
	"s3_partition": {
		Group:  "The S3 file server",
		Detail: "`aws`, `aws-us-gov`, or `aws-cn`. The endpoint hostname and the signing scope both come from this, so a GovCloud estate sets it and nothing else changes.",
	},
	"s3_endpoint": {
		Group:  "The S3 file server",
		Detail: "For MinIO, Ceph, or another S3-compatible service. Setting it replaces the derived endpoint entirely.",
	},
	"s3_path_style": {
		Group:  "The S3 file server",
		Detail: "Addresses the bucket in the path rather than the hostname. Most S3-compatible services need this; real S3 does not.",
	},
	"s3_dualstack": {
		Group:  "The S3 file server",
		Detail: "Uses the IPv6-capable endpoints.",
	},
	"s3_access_key_id": {
		Group:  "The S3 file server",
		Detail: "A static key. Prefer a role, an instance profile, or the environment: a key in a configuration file is a key in a backup, in a config management tree, and eventually in a git history.",
	},
	"s3_secret_access_key": {
		Group:  "The S3 file server",
		Detail: "The secret half. Prefer `s3_secret_access_key_file`, which keeps it out of the file everything else reads.",
	},
	"s3_secret_access_key_file": {
		Group:  "The S3 file server",
		Detail: "A file holding the secret, required to be mode 600. This is the form to use when a static credential is unavoidable.",
	},
	"s3_role_arn": {
		Group:  "The S3 file server",
		Detail: "A role to assume once the base credentials resolve, so the long-lived credential is only ever allowed to assume, and the credential that reads the bucket is short-lived.",
	},
	"s3_role_session": {
		Group:  "The S3 file server",
		Detail: "The session name the assumed role is recorded under, which is what appears in CloudTrail. Name it after the hub.",
	},
	"s3_web_identity_token_file": {
		Group:  "The S3 file server",
		Detail: "The projected token an EKS service account gets. With `s3_role_arn` it needs no other credential at all, which is the arrangement to prefer everywhere it is available.",
	},
	"s3_timeout": {
		Group:  "The S3 file server",
		Detail: "Bounds one request to S3, the listing and each object fetch.",
	},
	"s3_update_interval": {
		Group:  "The S3 file server",
		Detail: "How often the hub lists the buckets. 0 lists only on demand.",
	},
	"s3_cache_dir": {
		Group:  "The S3 file server",
		Detail: "Where fetched objects live. Discardable.",
	},
	"s3_env_allowlist": {
		Group:  "The S3 file server",
		Detail: "Which environments the bucket layout exposes.",
	},
	"s3_env_denylist": {
		Group:  "The S3 file server",
		Detail: "Applied after the allowlist.",
	},
	"relay": {
		Group:  "Relays",
		Detail: "Makes this hub a relay: it serves its own nodes and presents itself to an upstream hub as one connected client. Use one for a segment that cannot reach the main hub, or one whose returns must survive the link between them.",
	},
	"relay_upstream": {
		Group:  "Relays",
		Detail: "The hub this relay reports to. The relay enrols with it as an ordinary node first, and the upstream's policy must grant that node certificate the `relay.proxy` runner.",
	},
	"relay_upstream_port": {
		Group:  "Relays",
		Detail: "Only read when `relay_upstream` names no port.",
	},
	"relay_pki_dir": {
		Group:  "Relays",
		Detail: "The key material this relay enrolled with upstream, which is separate from the CA it issues its own nodes' certificates from. Two identities in two directories: a relay is a client above and an authority below. The certificate here is the relay's identity upstream, so a hub reads no `node_id`, and the relay renews it at half its life, writing the new key and certificate back to this directory. It is a root like `pki_dir`: the identity is in its `node` directory, where `halostat-node enroll --pki-dir` puts it, and a flat one from before that layout is moved there on first start.",
	},
	"relay_server_name": {
		Group:  "Relays",
		Detail: "The name to verify in the upstream's certificate, when the address dialled is not the name the certificate carries.",
	},
	"relay_spool_dir": {
		Group:  "Relays",
		Detail: "Where returns wait while the upstream is unreachable, drained oldest-first when it comes back. This is the durability that the syndic it replaces does not have: an outage delays returns rather than losing them.",
	},
	"relay_spool_max_size": {
		Group:  "Relays",
		Detail: "The ceiling on undelivered returns. Past it the relay refuses a new return rather than dropping the oldest, because the oldest is the one most likely to be the answer somebody is waiting for.",
	},
	"relay_event_tags": {
		Group:  "Relays",
		Detail: "Tag globs whose events are forwarded upstream. Empty forwards nothing, which is the safe default: forwarding everything is what floods a hub, and is why the syndic's all-or-nothing is worth replacing. `halostat/job/**` is a reasonable start.",
	},
	"relay_max_depth": {
		Group:  "Relays",
		Detail: "How many relays a connection may already be behind, 2 by default, because unbounded nesting is how a syndic estate becomes undebuggable. Each hub that accepts relays enforces its own setting, a relay's hub included: a relay connected straight to a hub is 1 deep, and one behind that relay is 2. A relay's hub refuses relays until its own upstream has said how deep it is.",
	},
	"gitfs_timeout": {
		Group:  "The git file server",
		Detail: "Bounds one git operation, a fetch or a clone, so a remote that hangs does not hold the file server for ever.",
	},
	"relay_timeout": {
		Group:  "Relays",
		Detail: "Bounds one upstream request.",
	},
	"relay_subordinates": {
		Group:  "Relays",
		Detail: "Read by the hub, and only with `accept_relays`. A mapping from each relay's node id to a list of node-id globs, such as `relay1.example: ['*.dmz.example']`. A relay claims only names matching its globs, and a relay with no entry claims none; no relay claims a name enrolled with this hub directly, in any state. A refused name is logged and emitted as `halostat/relay/<relay>/refused`, and the rest of the relay's list is kept. The policy's `relay.proxy` says a node may relay; this says for whom, which the policy cannot.",
	},
	"accept_relays": {
		Group:  "Relays",
		Detail: "Set on the hub relays report to, not on the relay. Off by default: a hub does not accept a relay's word about which nodes it proxies for unless it has been told to.",
	},
	"roster": {
		Group:  "Agentless mode",
		Detail: "Where the list of agentless targets comes from: `flat` reads a file, `sshconfig` reads the operator's own ssh config, `cache` uses nodes the hub already knows. `scan`, `cloud`, and `terraform` are named and refused.",
	},
	"roster_file": {
		Group:  "Agentless mode",
		Detail: "The roster for the `flat` backend.",
	},
	"ssh_binary": {
		Group:  "Agentless mode",
		Detail: "The halostat-node binary pushed to the target and verified by digest before it runs. It is static and needs nothing on the far side — no Python, which is the whole difference from salt-ssh.",
	},
	"ssh_command": {
		Group:  "Agentless mode",
		Detail: "The ssh binary to connect with. The system one, so the estate's `ssh_config`, jump hosts, certificate authentication, and `known_hosts` all work without being reimplemented.",
	},
	"scp_command": {
		Group:  "Agentless mode",
		Detail: "The copier used to push the binary.",
	},
	"ssh_options": {
		Group:  "Agentless mode",
		Detail: "Extra `-o` settings passed to both ssh and scp, for anything the estate's config does not already carry.",
	},
	"ssh_timeout": {
		Group:  "Agentless mode",
		Detail: "Bounds one target, so a machine that accepts a connection and then stops answering does not hold the run open.",
	},
	"hash_type": {
		Group:  "Filesystem layout",
		Detail: "The digest the hub's file server publishes with each file and listing, and the one a node checks a transfer against before caching it. `sha256` is the default, as in Salt, and stays so. A deployment following halostat's CNSA 1.0 profile sets `hash_type: sha384`, which is the hash CNSA 1.0 names; that brings the file server closer to the profile and does not by itself make an estate CNSA-compliant. Set it on the hub and on every node together. A node checks each body against the algorithm the hub names, not its own setting, so a node that has not changed yet is still served and still checks; but the entity tag it sends is in its own algorithm, the hub never matches it, and it is sent every file in full until the two agree (DIVERGENCE 5.983). It does not choose the hash of a `source_hash`, which is read from the digest, of `file.get_hash`, which takes `form`, or of a signed tree, which is the manifest's own `hash_type` (`halostat-hub tree manifest --hash-type`, defaulting to this). A masterless node reads its own tree and does not use it. The weaker options are not offered.",
	},
	"grains": {
		Group:  "Grains and the mine",
		Detail: "Static grains set in the configuration file, merged last so they override collected ones. This is where an estate puts `role` and `datacentre` — facts about a machine that the machine cannot work out for itself.",
	},
	"grains_refresh_interval": {
		Group:  "Grains and the mine",
		Detail: "How often grains are re-collected and re-pushed. A machine whose facts change — a disk added, an address moved — is stale to targeting until this fires or `saltutil.refresh_grains` is run.",
	},
	"grain_stale_after": {
		Group:  "Grains and the mine",
		Detail: "Read by the hub, not the node: when cached grains are old enough to be annotated as stale during targeting, so a match against a node that has not reported in a week says so.",
	},
	"cloud_grains": {
		Group:  "Grains and the mine",
		Detail: "Collects instance metadata from the cloud provider, over IMDSv2 only. Two things arrive: the whole `latest/meta-data` and `latest/dynamic` trees nested under the `meta-data` and `dynamic` grains, which is the shape Salt's `_grains/metadata.py` produced and which existing states index into; and the flat set SPEC 14.1 names — `cloud`, `instance_id`, `region`, `account_id`, `tags` and their neighbours — derived from the same walk rather than fetched again. The instance's own credential paths are never read. Opt-in because it costs a round trip to a link-local address at every collection, which on a machine that is not in a cloud is a timeout.",
	},
	"cloud_grains_timeout": {
		Group:  "Grains and the mine",
		Detail: "Bounds the whole walk, not one request. The walk is one request per node of the tree — roughly 120 on a plain instance — so a service answering slowly costs more than a single timeout would suggest. Exceeding it leaves the grains collected so far and a warning, never a node with no grains at all.",
	},
	"cloud_grains_exclude": {
		Group:  "Grains and the mine",
		Detail: "Metadata path prefixes to skip, such as `latest/meta-data/public-keys`. The instance's live access key, secret key and session token are excluded already and cannot be re-enabled here: Salt's metadata grain published all three as grains, where they reached the Salt master, the grain cache and `grains.items` output. <!-- lexicon:allow --> This is for the rest — a path your estate puts something sensitive behind, or one large enough to be worth not walking.",
	},
	"mine_functions": {
		Group:  "Grains and the mine",
		Detail: "What this node publishes for other nodes to read — addresses, versions, whatever a template on another machine needs. This is how a load balancer's tree learns its backends without an operator listing them.",
	},
	"mine_interval": {
		Group:  "Grains and the mine",
		Detail: "Publication interval, in minutes, matching Salt's units.",
	},
	"schedule": {
		Group:  "Scheduling and beacons",
		Detail: "Jobs the node starts on its own. This is what replaces the cron entry running `salt-call state.apply` on every machine: the schedule travels with the configuration, the run is recorded in the job cache like any other, and `maxrunning` stops two from overlapping.",
	},
	"timezone": {
		Group:  "Scheduling and beacons",
		Detail: "The IANA zone schedules are evaluated in. Set it explicitly on a fleet that spans zones, or `0 3 * * *` means a different moment on every machine. Each job may override it.",
	},
	"beacons": {
		Group:  "Scheduling and beacons",
		Detail: "Local conditions that become events on the hub's bus: a file changed, a service died, a disk filled. A beacon on its own does nothing; it is the reactor that turns the event into a job.",
	},
	"beacon_tick": {
		Group:  "Scheduling and beacons",
		Detail: "How soon the loop looks again at a beacon whose previous poll has not finished. Otherwise the loop sleeps until the next beacon is due, and a beacons.add, beacons.modify or beacons.enable wakes it, so an idle node does not wake between polls. Until issue 1280 this was a tick the loop took every 250ms whatever the intervals. Empty or 0 takes the default.",
	},
	"reactor": {
		Group:  "Reactors",
		Detail: "A mapping of event tag glob to the reaction SLS that runs when it matches. The pairing with beacons is the automation loop: something happens on a node, the hub notices, the hub acts.",
	},
	"reactor_workers": {
		Group:  "Reactors",
		Detail: "How many reactions may render and dispatch at once. Too few and a burst queues; too many and a burst becomes a thundering herd against the fleet.",
	},
	"reactor_queue_depth": {
		Group:  "Reactors",
		Detail: "How many events may wait. On overflow the oldest are dropped and the count is reported rather than the drop being silent, because a reactor that quietly stopped reacting is indistinguishable from one with nothing to do.",
	},
	"reactor_timeout": {
		Group:  "Reactors",
		Detail: "Bounds one reaction's render and dispatch.",
	},
	"max_causality_depth": {
		Group:  "Reactors",
		Detail: "How long a chain of cause and effect may grow before it is broken. This is the loop-breaker: a reaction that raises an event that matches its own trigger would otherwise run for ever.",
	},
	"extension_dir": {
		Group:  "Extensions",
		Detail: "Where verified extension bundles are cached. Nothing else should live in it; a writable directory inside it is a file the manifest does not list, and the store reports it as an unverified version.",
	},
	"extension_pins": {
		Group:  "Extensions",
		Detail: "Fixes each extension at a version and a Merkle root, so a bundle that changed underneath the estate fails to load rather than loading. This is the setting that makes an extension supply chain auditable.",
	},
	"extension_user": {
		Group:  "Extensions",
		Detail: "The account an extension drops to unless its manifest declares it needs root. Set it to something with no privileges of its own. Only a program running as root can drop to it; one that is not starts no extension and logs why. With it set, extensions are kept in <state_dir>-ext rather than inside state_dir, which that account cannot enter: the bundles readable by its group, and a working directory per extension that it owns. Sync once after setting it.",
	},
	"extension_group": {
		Group:  "Extensions",
		Detail: "Its group.",
	},
	"extension_timeout": {
		Group:  "Extensions",
		Detail: "Bounds one call into an extension. The process is killed with SIGTERM and then SIGKILL, so a wedged extension costs one job rather than the node.",
	},
	"extension_pool_size": {
		Group:  "Extensions",
		Detail: "How many processes one extension may have. A pool avoids paying process startup on every call; too large a pool on a small node is memory that the state run needed.",
	},
	"returner": {
		Group:  "Returners",
		Detail: "Where a node sends its answers besides the hub: `local`, `local_cache`, `file`, `syslog`, `webhook`, or `smtp`. A returner named here that this build does not have is not fatal — it fails every return with the reason instead, because a node that will not start cannot be sent the extension that would provide it.",
	},
	"returner_timeout": {
		Group:  "Returners",
		Detail: "Bounds one delivery.",
	},
	"event_return": {
		Group:  "Returners",
		Detail: "Ships the whole event stream to a returner, which SPEC 20.3 calls the recommended path to a SIEM. It resumes from a bus offset, so a receiver that was unreachable for an hour catches up rather than leaving an hour-shaped hole in the audit trail.",
	},
	"event_return_tags": {
		Group:  "Returners",
		Detail: "Tag globs to ship, comma-separated. Empty ships everything, which is usually more than a SIEM wants to be charged for.",
	},
	"event_return_batch": {
		Group:  "Returners",
		Detail: "Events read from the bus per shipment.",
	},
	"event_return_from": {
		Group:  "Returners",
		Detail: "Where to start on a first run: `latest`, `earliest`, or an explicit offset. `earliest` on a hub with months of history ships months of history.",
	},
	"returner_file": {
		Group:  "Returners",
		Detail: "The path the file returner appends to, as NDJSON.",
	},
	"returner_file_max_size": {
		Group:  "Returners",
		Detail: "Rotates past this many bytes; 0 never rotates, which fills a disk.",
	},
	"returner_file_keep": {
		Group:  "Returners",
		Detail: "How many rotated copies survive.",
	},
	"returner_syslog_address": {
		Group:  "Returners",
		Detail: "`host:port`, or empty for the local socket.",
	},
	"returner_syslog_network": {
		Group:  "Returners",
		Detail: "`tcp` or `udp`. UDP drops silently under load, which for an audit trail is the wrong trade.",
	},
	"returner_syslog_tag": {
		Group:  "Returners",
		Detail: "The RFC 5424 app-name the receiver filters on.",
	},
	"returner_syslog_facility": {
		Group:  "Returners",
		Detail: "The syslog facility.",
	},
	"returner_syslog_tls": {
		Group:  "Returners",
		Detail: "Wraps the connection in TLS. Syslog over the network without it is the estate's job history in plaintext.",
	},
	"returner_syslog_ca_file": {
		Group:  "Returners",
		Detail: "The CA to verify the receiver against. An internal CA is the common case, and this is how it is trusted without disabling verification.",
	},
	"returner_webhook_url": {
		Group:  "Returners",
		Detail: "An `https://` endpoint. There is no plaintext form.",
	},
	"returner_webhook_ca_file": {
		Group:  "Returners",
		Detail: "The CA to verify the receiver against, for an endpoint behind an estate's own CA.",
	},
	"returner_webhook_secret": {
		Group:  "Returners",
		Detail: "The HMAC signing secret (SHA-256 unless `returner_webhook_hash` says otherwise), so the receiver can tell a real delivery from anything else that found the URL. Prefer the file form.",
	},
	"returner_webhook_secret_file": {
		Group:  "Returners",
		Detail: "A file holding the secret, mode 600.",
	},
	"returner_webhook_hash": {
		Group:  "Returners",
		Detail: "The hash of the HMAC in `X-Halostat-Signature`: `sha256`, which is bare hex and what every release before this key sent, or `sha384`, written `sha384=<hex>` so the receiver can see what to verify with. SHA-384 is the one the CNSA 1.0 profile asks for. Change the receiver first: one that compares the header to a bare SHA-256 digest refuses every `sha384=` delivery, and a return the receiver refuses with a 4xx is spooled and then discarded at the next drain. The API's own hook ingress verifies SHA-256 only. Any other value stops the process at startup, naming this key.",
	},
	"returner_webhook_attempts": {
		Group:  "Returners",
		Detail: "Delivery attempts before the return is spooled instead. Each attempt is stamped when it is sent, so a retry in the same second repeats the signature and `X-Halostat-Nonce`, which is a digest of the stamp and the body and not random. The API's hook ingress records a signature only after the delivery lands, so it does not refuse that retry as a replay.",
	},
	"returner_spool_max_size": {
		Group:  "Returners",
		Detail: "The ceiling on undelivered returns held on disk.",
	},
	"returner_smtp_address": {
		Group:  "Returners",
		Detail: "`host:port` of the mail server.",
	},
	"returner_smtp_from": {
		Group:  "Returners",
		Detail: "The envelope sender.",
	},
	"returner_smtp_to": {
		Group:  "Returners",
		Detail: "Recipients, comma-separated.",
	},
	"returner_smtp_subject": {
		Group:  "Returners",
		Detail: "A fixed subject, or empty to describe the return.",
	},
	"returner_smtp_username": {
		Group:  "Returners",
		Detail: "Refused without `returner_smtp_tls`, because a password on a plaintext SMTP connection is a password on the wire.",
	},
	"returner_smtp_password": {
		Group:  "Returners",
		Detail: "The same, and the same refusal.",
	},
	"returner_smtp_tls": {
		Group:  "Returners",
		Detail: "Requires STARTTLS.",
	},
	"nodegroups": {
		Group:  "Targeting and the job cache",
		Detail: "Named compound expressions, so `halostat-hub run webservers state.apply` means whatever the estate decided it means. A name is easier to review in a policy than the expression it stands for.",
	},
	"job_cache": {
		Group:  "Targeting and the job cache",
		Detail: "The backend holding job records and returns.",
	},
	"job_cache_retention": {
		Group:  "Targeting and the job cache",
		Detail: "How long a job's record is kept. This is the estate's audit trail of what ran and what answered, so keep it longer than the time it takes to notice a problem.",
	},
	"job_cache_max_size": {
		Group:  "Targeting and the job cache",
		Detail: "Retention by total size, whichever binds first.",
	},
	"queue_max_ttl": {
		Group:  "Targeting and the job cache",
		Detail: "The longest a job submitted with the `queue` offline policy may wait for a node that is away, counted from submission. A job asking for longer, by `--ttl` or a signed expiry, is refused when it is submitted rather than shortened. Delivery is authorized again when the node returns, so a submitter who has lost access runs nothing; this bounds how stale a queued instruction can be when it arrives.",
	},
	"node_data_cache": {
		Group:  "Targeting and the job cache",
		Detail: "Keeps each node's grains, pillar, and mine on the hub. Targeting on grains needs it: without it the hub has nothing to match against but the node's name.",
	},
	"event_retention": {
		Group:  "The event bus",
		Detail: "How long the bus keeps a record. Reactors read from it, `event listen` reads from it, and an event returner resumes from an offset in it, so this is also how long a receiver may be down without losing anything.",
	},
	"event_max_size": {
		Group:  "The event bus",
		Detail: "A ceiling on the whole bus, whichever binds first.",
	},
	"event_tag_compat": {
		Group:  "The event bus",
		Detail: "Additionally emits every event under its `salt/` equivalent, so a reactor or a consumer written against Salt's tags keeps matching during a migration. Doubles the volume; turn it off once nothing needs it.",
	},
	"policy": {
		Group:  "Authorization",
		Detail: "The RBAC file, deny by default. One file with one grammar, replacing Salt's `publisher_acl`, `external_auth`, `peer`, `peer_run`, and `client_acl`. Read by both the hub and the API, and `halostat-hub policy test` evaluates a request against it without running anything.",
	},
	"accounts": {
		Group:  "Authorization",
		Detail: "Local accounts for break-glass and automation identities, not the primary operator path. An absent file is an empty set rather than an error, so an estate on OIDC alone needs none.",
	},
	"legacy_acl": {
		Group:  "Authorization",
		Detail: "Salt ACL keys the migration shim preserved verbatim for review rather than translating, because translating them silently would produce an authorization file nobody had read. Convert them into `policy` and delete this.",
	},
	"token_lifetime": {
		Group:  "The API service",
		Detail: "How long a token issued at login is good for. The roles are frozen into it at issue, so a role granted later does not widen a token already in someone's hands — which also means a role taken away is a reason to revoke rather than something that takes effect on its own.",
	},
	"token_idle": {
		Group:  "The API service",
		Detail: "How long a token may go unused before it stops, independently of its lifetime.",
	},
	"token_retention": {
		Group:  "The API service",
		Detail: "How long an expired token's record is kept for the audit. Pruned on an interval rather than at every read.",
	},
	"max_body": {
		Group:  "The API service",
		Detail: "The largest request body the service will read, so a client cannot make it run out of memory.",
	},
	"tls_cert": {
		Group:  "The API service",
		Detail: "The certificate the API presents to its own clients — browsers and scripts — which is a different certificate from the operator one it presents to the hub.",
	},
	"tls_key": {
		Group:  "The API service",
		Detail: "Its key.",
	},
	"tls_cert_mldsa87": {
		Group:  "The API service",
		Detail: "An ML-DSA-87 certificate the API serves beside `tls_cert`. Shown to a client whose signature algorithms admit only ML-DSA, which is one under `GODEBUG=tlsauth=pq`, and to one that offers the ALPN token `halite/1+ml-dsa-87`; every other client is shown the P-384 certificate, because a Go 1.27 client offers ML-DSA by default whatever roots it holds. Set both settings or neither. A pair whose key is not ML-DSA-87 stops the service at startup and is not served if it replaces this one later. Read again when it changes, as the P-384 one is. Go loads an ML-DSA key only in its seed-only form, and OpenSSL 3.5 writes both the seed and the expanded key unless told otherwise, which stops the service at startup; `openssl pkey -in KEY -provparam ml-dsa.output_formats=seed-only -out KEY.seed` converts one.",
	},
	"tls_key_mldsa87": {
		Group:  "The API service",
		Detail: "The key for `tls_cert_mldsa87`.",
	},
	"api_operator": {
		Group:  "The API service",
		Detail: "Which operator certificate the service presents to the hub. The API is a client of the hub, deliberately, so compromising it yields one certificate bounded by one policy rather than the control plane. Grant it less than the sum of its operators and it gets exactly that.",
	},
	"hook_client_ca": {
		Group:  "The API service",
		Detail: "A PEM bundle of the CAs that issue the certificates senders to `auth: mtls` hooks present. When it is set the API asks every client for a certificate and verifies one that is offered; a client that offers none is let through, because operators authenticate with tokens, so a certificate admits nobody to anything but an mtls hook whose `client` it names. An mtls hook without this set stops the service. Read at startup: to rotate, add the new CA beside the old, restart, reissue the senders, then remove the old one and restart. Not usable behind a proxy that ends TLS, which would not pass the certificate on.",
	},
	"hook_client_revoked": {
		Group:  "The API service",
		Detail: "A file of the SHA-256 fingerprints of `auth: mtls` hook sender certificates the API no longer admits, one to a line, in hex with or without colons or a `sha256:` prefix; blank lines and `#` comments are skipped. It is read again whenever it changes, so revoking a sender needs no restart. A file that will not parse stops the service at startup, and after startup refuses every mtls delivery until it is put right, rather than admitting senders on a list nobody can read. `openssl x509 -noout -fingerprint -sha256 -in sender.pem` prints a line it accepts.",
	},
	"hooks": {
		Group:  "The API service",
		Detail: "Webhook ingress paths. Every one declares an authentication method; there is no unauthenticated hook, and a hook configuration that will not parse stops the service rather than serving some of them.",
	},
	"metrics": {
		Group:  "Logging and diagnostics",
		Detail: "Records Prometheus metrics and serves them at `/v1/metrics`. On by default, because a backpressure design is only auditable if the counters were there before anyone needed them. The hub and the API serve them on the port they already listen on; a node listens for nothing until `metrics_listen` says otherwise.",
	},
	"metrics_listen": {
		Group:  "Logging and diagnostics",
		Detail: "The address `halostat-node connect` serves its exposition on, typically `:4512`. Empty, the default, means the agent opens no port at all: a node dials the hub and is dialled by nothing, and a listener on every managed machine is a decision an operator makes rather than one that arrives with an upgrade. Only the agent serves it — a one-shot `halostat-node call` has no port and no need of one.",
	},
	"metrics_tls_cert": {
		Group:  "Logging and diagnostics",
		Detail: "The certificate the metrics listener presents. Required whenever `metrics_listen` is set, because there is no plaintext mode: a node's exposition says which functions ran, which extensions, and when a deployment went out, which is the same argument that put the hub's behind a certificate. The node's own `node.crt` will not do — it is issued for client authentication and carries no name a scraper could verify — so this is a certificate you supply, exactly as `halostat-api` takes `tls_cert`. `x509.certificate_managed` can keep it renewed from the tree.",
	},
	"debug_socket": {
		Group:  "Logging and diagnostics",
		Detail: "Turns on the profiling endpoint of the hub or of the node agent: Go's `net/http/pprof` handlers (CPU, heap, goroutines, mutex and block contention, execution traces) served on a Unix socket at this path, mode 600, so that only the serving account and root can open it. Read a profile with `curl --unix-socket <path> http://hub/debug/pprof/profile?seconds=30 -o cpu.pb.gz` and `go tool pprof`. Off by default, and a socket rather than a port because a goroutine dump carries the requests in flight, which is more than the metrics exposition says and that is served only behind a certificate. The directory must be writable by the serving account; under the systemd unit, a path in `state_dir` is. A stale socket a killed process left is replaced; any other file at the path stops the hub, and on a node is reported and not served, because a node that will not start over a diagnostic setting is one no highstate can reach to take the setting out. A node serves it only from `halostat-node connect`, for as long as the agent runs; a one-shot `halostat-node call` has no socket, and is over before a profile of it could be read. Not built on Windows.",
	},
	"debug_mutex_fraction": {
		Group:  "Logging and diagnostics",
		Detail: "Turns on the mutex profile: on average one in this many contention events on a `sync.Mutex` is recorded (Go's `runtime.SetMutexProfileFraction`). 0, the default, records none, and the profile is empty. Set only with `debug_socket`; on its own it is refused by the hub, because it costs time and nothing could read it, and ignored with a warning by a node, which is not stopped over a diagnostic setting. 5 to 100 is the usual range for an investigation.",
	},
	"debug_block_rate": {
		Group:  "Logging and diagnostics",
		Detail: "Turns on the block profile: on average one blocking event is recorded per this many nanoseconds spent blocked on channels, selects and locks (Go's `runtime.SetBlockProfileRate`). 0, the default, records none; 1 records every one and is expensive on a busy hub or node. Set only with `debug_socket`, for the same reason as `debug_mutex_fraction`.",
	},
	"metrics_tls_key": {
		Group:  "Logging and diagnostics",
		Detail: "The key for `metrics_tls_cert`, mode 600 and readable by the account the agent runs as.",
	},
	"metrics_tls_cert_mldsa87": {
		Group:  "Logging and diagnostics",
		Detail: "An ML-DSA-87 certificate `metrics_listen` serves beside `metrics_tls_cert`. Shown to a client whose signature algorithms admit only ML-DSA, which is one under `GODEBUG=tlsauth=pq`, and to one that offers the ALPN token `halite/1+ml-dsa-87`; every other client is shown the P-384 certificate, because a Go 1.27 client offers ML-DSA by default whatever roots it holds. Set both settings or neither. A pair whose key is not ML-DSA-87 stops the service at startup and is not served if it replaces this one later. Read again when it changes, as the P-384 one is. Go loads an ML-DSA key only in its seed-only form, and OpenSSL 3.5 writes both the seed and the expanded key unless told otherwise, which stops the service at startup; `openssl pkey -in KEY -provparam ml-dsa.output_formats=seed-only -out KEY.seed` converts one.",
	},
	"metrics_tls_key_mldsa87": {
		Group:  "Logging and diagnostics",
		Detail: "The key for `metrics_tls_cert_mldsa87`, mode 600 and readable by the account the agent runs as.",
	},
	"metrics_client_ca": {
		Group:  "Logging and diagnostics",
		Detail: "When set, the listener refuses a scraper that does not present a client certificate signed by this CA. The enrollment CA at `<pki_dir>/hub/ca.crt` is the obvious one, so a certificate from `halostat-hub keys operator create prometheus` is what the scraper carries. Left empty the port is served to anyone who can reach it, which is a decision to make deliberately rather than by omission.",
	},
	"ldap_address": {
		Group:  "LDAP and Active Directory",
		Detail: "`host:port` of the directory. Empty disables LDAP entirely; a login naming it is then refused by name rather than falling through to local accounts.",
	},
	"ldap_tls": {
		Group:  "LDAP and Active Directory",
		Detail: "`ldaps` or `starttls`. There is no plaintext mode: a bind is a password on the wire.",
	},
	"ldap_ca_file": {
		Group:  "LDAP and Active Directory",
		Detail: "The CA to verify the directory against. An internal CA is the common case for a directory, and this is how it is trusted without disabling verification.",
	},
	"ldap_server_name": {
		Group:  "LDAP and Active Directory",
		Detail: "The name to verify in the directory's certificate when it differs from the address dialled.",
	},
	"ldap_bind_dn": {
		Group:  "LDAP and Active Directory",
		Detail: "The service account this client searches with. It needs to read users and groups and nothing else.",
	},
	"ldap_bind_password": {
		Group:  "LDAP and Active Directory",
		Detail: "Its password. Prefer the file form.",
	},
	"ldap_bind_password_file": {
		Group:  "LDAP and Active Directory",
		Detail: "A file holding the bind password, mode 600.",
	},
	"ldap_user_base_dn": {
		Group:  "LDAP and Active Directory",
		Detail: "The subtree operators are looked for in.",
	},
	"ldap_user_filter": {
		Group:  "LDAP and Active Directory",
		Detail: "How they are looked for; `%s` is the username, escaped by this client rather than interpolated raw, so a username containing filter syntax cannot rewrite the query.",
	},
	"ldap_member_of_attribute": {
		Group:  "LDAP and Active Directory",
		Detail: "The attribute on a user entry listing their groups — `memberOf` in Active Directory. Faster than searching groups, when the directory maintains it.",
	},
	"ldap_group_base_dn": {
		Group:  "LDAP and Active Directory",
		Detail: "The subtree that holds the groups the role map names. Required: a `memberOf` group outside it grants nothing, and the group search looks only under it. The role map names a group by its bare name, so without it a user who may create a group anywhere in the directory could name one after a mapped group.",
	},
	"ldap_group_filter": {
		Group:  "LDAP and Active Directory",
		Detail: "The group search; `%s` is the escaped user DN.",
	},
	"ldap_group_attribute": {
		Group:  "LDAP and Active Directory",
		Detail: "The attribute on a group entry holding the name that `ldap_role_map` matches.",
	},
	"ldap_nested_depth": {
		Group:  "LDAP and Active Directory",
		Detail: "How far to follow a group's own memberships. Nested groups are how an estate's real structure is usually expressed, and unbounded following is how one lookup becomes hundreds.",
	},
	"ldap_principal_attribute": {
		Group:  "LDAP and Active Directory",
		Detail: "The attribute naming the operator in the audit trail. Empty uses the directory entry's value of the attribute the user filter matches, `uid` for `(uid=%s)`, so `ED` and `ed` are one principal; when the filter names no such attribute, the username as typed.",
	},
	"ldap_role_map": {
		Group:  "LDAP and Active Directory",
		Detail: "Maps a directory group to role names in the policy. The roles have to exist there or they grant nothing; group membership never appears in the policy as a principal.",
	},
	"ldap_timeout": {
		Group:  "LDAP and Active Directory",
		Detail: "Bounds one directory operation, so a directory that stops answering fails a login rather than hanging it.",
	},
	"oidc_issuer": {
		Group:  "OpenID Connect",
		Detail: "The provider's issuer URL. Empty disables OIDC, and a login naming it is refused by name.",
	},
	"oidc_client_id": {
		Group:  "OpenID Connect",
		Detail: "This service's client id at the provider.",
	},
	"oidc_client_secret": {
		Group:  "OpenID Connect",
		Detail: "The client secret. Prefer the file form.",
	},
	"oidc_client_secret_file": {
		Group:  "OpenID Connect",
		Detail: "A file holding the client secret, mode 600.",
	},
	"oidc_audience": {
		Group:  "OpenID Connect",
		Detail: "The audience tokens must carry. Empty takes the client id, which is what most providers issue.",
	},
	"oidc_redirect_url": {
		Group:  "OpenID Connect",
		Detail: "Where the provider sends an operator back to, and it has to match what is registered at the provider exactly.",
	},
	"oidc_scopes": {
		Group:  "OpenID Connect",
		Detail: "Extra scopes, comma-separated. `openid` is always sent; a groups claim usually needs one more.",
	},
	"oidc_groups_claim": {
		Group:  "OpenID Connect",
		Detail: "A colon-delimited path to the claim holding an operator's groups, because providers nest it differently.",
	},
	"oidc_principal_claim": {
		Group:  "OpenID Connect",
		Detail: "Which claim names the operator in the audit trail. Prefer an immutable one over an email address, which people change.",
	},
	"oidc_role_map": {
		Group:  "OpenID Connect",
		Detail: "Maps a provider group to role names in the policy, the same way the LDAP one does.",
	},
	"oidc_ca_file": {
		Group:  "OpenID Connect",
		Detail: "The CA to verify the provider against, for a provider inside the estate.",
	},
	"oidc_skew": {
		Group:  "OpenID Connect",
		Detail: "How much clock difference is tolerated on a token's `exp` and `nbf`. Small, and not a substitute for NTP.",
	},
	"quiesce": {
		Group:  "Node execution controls",
		Detail: "Refuses every job but the allowlist, so a machine can be taken out of automation without being taken off the network. Salt calls this blackout. It covers a job sent live, one queued while the node was away, and the node's own schedule; each is refused with the reason `quiesced`, recorded in the evidence chain and counted in `halostat_node_jobs_refused_total`. No job can lift it, because it is this node's own configuration: edit it and restart the node. The node's pillar can quiesce it as well, by this key or Salt's `minion_blackout`, and can never lift a quiesce set here; when both quiesce the node, only a function on both allowlists runs (SPEC 9.6). <!-- lexicon:allow -->",
	},
	"quiesce_allowlist": {
		Group:  "Node execution controls",
		Detail: "What is still permitted while quiesced, as a list of exact function names. `grains.*` is not a pattern here, as it is not in Salt's `minion_blackout_whitelist`. Keep `test.ping` and the grains readers in it, or a quiesced node looks like a dead one. Empty, a quiesced node refuses everything. A pillar's own `quiesce_allowlist` can narrow this list and never widen it. <!-- lexicon:allow -->",
	},
	"parallel_jobs": {
		Group:  "Node execution controls",
		Detail: "Lets jobs run alongside one another by default, as `halostat-hub run --parallel` does for one job. A job running beside others holds the lock of its module family, so two `pkg` jobs still take turns while a `pkg` job and a `service` job do not. A state run always runs alone, whatever this says, because a highstate reaches every family at once. Off by default, because two runs converging the same machine at once is how a machine ends up in neither state. A value that is neither true nor false is off.",
	},
	"job_queue_depth": {
		Group:  "Node execution controls",
		Detail: "How many jobs may wait before the node refuses more. Refusing is the honest answer: the alternative is a queue that grows until the node dies with a backlog nobody can see.",
	},
	"require_job_signature": {
		Group:  "Node execution controls",
		Detail: "SPEC 25.6's detached signing, for estates where a compromised hub must not equal a compromised fleet: the signature is made by a key the hub does not hold, so a hub that has been taken over can dispatch nothing this node will run. `true` requires one on every job and `false` on none; a list requires one per function class — `arbitrary_code` (the functions a wildcard never grants, such as `cmd.run`), `state` (applying a state, as opposed to rendering it), and `mutating` (anything that changes the machine). SPEC 25.6 recommends `[arbitrary_code, state]`, which leaves read-only functions unsigned so that a node can still be asked what is wrong with it without a signing step. A signed job must also be targeted by something this node can evaluate about itself, so a nodegroup target is refused: the node has no way to know whether it is in one, and this is the control whose whole purpose is to not take the hub's word for anything.",
	},
	"job_signer_keys": {
		Group:  "Node execution controls",
		Detail: "The public keys whose detached job signatures this node accepts, as `<name> <base64 key>` — the same shape as `extension_trust_keys`, and what `halostat-hub keys signer create` prints. The key is a DER SubjectPublicKeyInfo, which is what `openssl ec -pubout -outform DER` and a KMS both produce. Every key is tried, so the job does not say which one checks it. A key is ECDSA P-384 or ML-DSA-87, and a signer with both is two lines under one name, which is what `keys signer create` prints. **Once any line is ML-DSA-87, every job needs both halves**: a P-384 signature, and an ML-DSA-87 one by the key of the same name. That holds for every signer, so add ML-DSA-87 lines only when every signer signs with both (DIVERGENCE 5.801). A line that is not a usable key — malformed, or neither ECDSA P-384 nor ML-DSA-87 — is skipped with a warning and counted in `halostat_node_trust_keys_skipped`, and the node starts (DIVERGENCE 5.793). It used to stop the node, but this list is usually managed by the tree, and a node stopped over it cannot be sent the highstate that corrects it. Skipping fails closed: a job has to verify against a key that is loaded. With every line skipped and `require_job_signature` on, the node refuses every signed job and says the lines were unusable, so alert on the gauge rather than wait for a refusal.",
	},
	"job_signature_max_ttl": {
		Group:  "Node execution controls",
		Detail: "A signed job whose expiry is further off than this when it arrives is refused, as is one with no expiry at all. A signature is an authorisation, and one that lasts a decade is a permanent one that a compromised hub can hold and deliver whenever suits it; the bound is also what keeps the record of signed jobs this node must remember, to refuse a replay, finite. An hour by default: four times the fifteen minutes `halostat-hub run --sign-key` signs for unless given `--ttl`, and the lifetime the hub gives a queued job. A minute of clock difference is tolerated on top. Raise it on the nodes that should accept jobs signed with a longer `--ttl`. Only signed jobs are held to it.",
	},
	"require_state_signature": {
		Group:  "Node execution controls",
		Detail: "SPEC 25.8's signed state content, the tree's half of what `require_job_signature` does for jobs: a signer off the hub lists an environment's tree into `_halite/manifest.json` and signs it with a key the hub does not hold (`halostat-hub tree sign`), and a node that requires it applies only files that manifest names, with the digests it names, for the environment it names, never older than the newest it has already accepted. `true` refuses a state run, and any read of the tree, without a valid manifest, naming the environment and the reason. `warn` checks everything the same way, logs and counts in `halostat_node_tree_refusals_total` every refusal `true` would have made, and goes on as `false` does: it is how to roll the requirement out. A value that is none of the three stops the node at startup. **Pillar is outside it**: the hub compiles pillar, so a signed state that puts a pillar value into a command or a file is still steered by the hub through that value. Treat pillar as untrusted input in a tree you sign.",
	},
	"state_signer_keys": {
		Group:  "Node execution controls",
		Detail: "The public keys whose signed manifests this node accepts, in the shape `job_signer_keys` takes and `halostat-hub keys signer create` prints. Separate from `job_signer_keys` deliberately: a CI job that signs the tree and an operator who signs jobs are different authorities, and the signatures are in different domains so that neither can be replayed as the other. Every key is tried against every signature line, so the signature does not say which key checks it. A line that is not a usable key is skipped with a warning and counted in `halostat_node_trust_keys_skipped`, for the reason `job_signer_keys` gives (DIVERGENCE 5.793), and an empty list with the requirement on does not stop the node either: the node starts, answers exec jobs that read no tree, and refuses every state run saying that this list is empty, because where the node's configuration is itself managed by the tree a fatal setting could be repaired only at the console. One valid signature from one trusted key is enough in this version — a P-384 line, and once any key here is ML-DSA-87 an ML-DSA-87 line by the same signer as well, `job_signer_keys`'s rule (DIVERGENCE 5.801); the signature file already takes several lines, so a later version can require two signers without changing the format.",
	},
	"state_manifest_max_age": {
		Group:  "Node execution controls",
		Detail: "A freeze bound. A compromised hub can keep serving the newest manifest a node has accepted and withhold its successor, and without a bound the node cannot tell that from a quiet month. Thirty days by default, so a tree must be re-signed at least that often: a CI job that signs nightly with a new `issued` has weeks of slack. The cost is the other side of the same rule. **A hub outage longer than this stops state runs on every node that requires signatures**: the node applies the last revision it accepted while that revision is young enough, and then refuses it like any other, logging that the manifest was issued too long ago and naming this setting, while `halostat-node doctor`'s `state signatures` check reports the accepted revision's age as a failure. `0` turns the bound off, for an estate where a long outage matters more than a freeze; a manifest's own `expires` is honoured either way. A minute of clock difference is tolerated. A value that is not a duration stops the node at startup.",
	},
	"state_signature_local": {
		Group:  "Node execution controls",
		Detail: "Whether the requirement also covers this node's own `file_roots`: `--local`, and the tree a node falls back to when its hub does not serve files at startup. On by default, a maintainer decision: without it an unreachable file server at startup would be a way round the requirement. The local roots then need their own signed `_halite/` directory, or the node applies nothing from them. Root on the node can turn this off, so it is about one rule everywhere rather than about protecting a node from its own administrator.",
	},
	"evidence": {
		Group:  "Node execution controls",
		Detail: "SPEC 25.7's node-side record: every job this node accepted, refused or finished, every extension bundle that changed, and the configuration in effect at each start, written before the job runs and hash-chained so that altering or removing an entry breaks every entry after it. On by default, because a record that is kept only where somebody remembered to turn it on is not a record. `halostat-node verify-evidence` checks the chain. It is unrelated to `sys.evidence`, which is how much anybody has demonstrated about a module. Note what it is not: anything with root on the node can rewrite the whole chain, so it is evidence about a compromised hub rather than about a compromised node, and what closes that gap is keeping the head hash somewhere the node cannot reach.",
	},
	"evidence_dir": {
		Group:  "Node execution controls",
		Detail: "Empty puts the chain under `<state_dir>/evidence`, which SPEC 27.3 allocates it. Point it at a filesystem with room: nothing here deletes a sealed segment, because a record the audited system prunes on its own is not one an investigator can rely on.",
	},
	"evidence_max_bytes": {
		Group:  "Node execution controls",
		Detail: "The current segment is sealed at this size and a new one started; the chain continues across the boundary, so this changes how the record is filed and not what it contains. Sealed segments are named for the record they start at and nothing removes them.",
	},
	"evidence_anchor_rate": {
		Group:  "Identity and connection",
		Detail: "Read by the hub. How many evidence-head reports one node may make a second, sustained, as a token bucket; a report over it is refused with 429 before the hub reads, signs or writes anything, and the node's next report covers its head. A node reports when its stream opens and after each job, so its honest rate is its job rate; raise this only for a node that runs many jobs a second and is anchored later than you want. What it bounds is a compromised node writing to its own anchor file as fast as the hub will fsync.",
	},
	"evidence_anchor_burst": {
		Group:  "Identity and connection",
		Detail: "Read by the hub. How many evidence-head reports one node may make at once before `evidence_anchor_rate` applies: a highstate's jobs finishing together, or a node reconnecting. Below one, the default of 60 is used.",
	},
	"enroll_source_rate": {
		Group:  "Identity and connection",
		Detail: "Read by the hub. How many enrollment requests one address may make a second, sustained, as a leaky budget; over it the hub answers 429 with a Retry-After before the request reaches the key store, and counts it as `halostat_hub_enrollments_total{result=\"rate_limited\"}`. Only requests that leave a new pending record, are refused, or are malformed are charged: a certificate issued and a node asking again about its own pending request are not, and a request whose bootstrap token would spend is not charged at all, up to one request in flight for each use the token has left. So a token-mode bootstrap is never held, however many of its nodes ask at once, and neither are nodes running `enroll --wait`. An IPv6 address is held by its /64. The default, one every ten seconds after `enroll_source_burst`, means one address takes nearly three hours rather than half a minute to fill the 1,024 pending records. `halostat-node enroll --wait` waits and retries when it is held. Zero or below uses the default.",
	},
	"enroll_source_burst": {
		Group:  "Identity and connection",
		Detail: "Read by the hub. How many charged enrollment requests one address may make at once before `enroll_source_rate` applies: a rack of machines behind one address enrolled in manual mode. Below one, the default of 32 is used.",
	},
	"max_node_connections": {
		Group:  "Identity and connection",
		Detail: "Read by the hub. How many node subscribe streams -- the long-lived connection each node holds -- the hub keeps at once. A node over it is answered 503 with the code `hub_full` before its request body is read, keeps running from what it last received, as it would through an outage, and reconnects on its own backoff; it is counted as `halostat_hub_node_connect_refused_total`, and the hub logs a warning at most once a minute. A node that already holds a stream is never refused, because its new stream replaces the old one. A relay counts as one, whatever is behind it. A node's other requests -- returns, pillar, files -- are not counted or refused, so a full hub does not lose a job's result. Each stream holds a file descriptor and a node's other requests hold more, so the hub's descriptor limit (`LimitNOFILE` in the shipped unit, 65,536) must be well above this; raise both together. Below one, the default of 25,000 is used.",
	},
	"node_event_rate": {
		Group:  "Identity and connection",
		Detail: "Read by the hub. How many bytes of event data (`event.send`, beacons) one node may post a second, sustained, as a token bucket; an event over it is refused with 429 and counted as `halostat_events_dropped_total{reason=\"node_rate\"}`. The bus is bounded by size and pruned oldest first, so without this one node could push every node's history off it. The default, 64 KiB a second, is a node sending a beacon event several times a second with room to spare.",
	},
	"node_event_burst": {
		Group:  "Identity and connection",
		Detail: "Read by the hub. How many bytes of event data one node may post at once before `node_event_rate` applies. An event larger than the burst is allowed from a full bucket, so the largest event a node may post at all, 1 MiB, always gets through eventually. Below one, the default of 8 MiB is used.",
	},
	"extension_trust_keys": {
		Group:  "Extensions",
		Detail: "The keys whose signed bundles this node accepts, as `<name> <base64 key>`: an ECDSA P-384 key or an ML-DSA-87 key in DER SubjectPublicKeyInfo form, which is what `halostat-hub extensions key create` prints (one line of each, under one name) and `openssl pkey -pubout -outform DER` produces. **Once any line is ML-DSA-87, every bundle needs both signatures**, the P-384 one and an ML-DSA-87 one by the key of the same name, which a bundle signed before DIVERGENCE 5.802 does not have: add ML-DSA-87 lines only once every bundle the node runs is signed again. An extension is code, so this is the same decision as trusting a package repository. A line that is not a usable key is skipped with a warning, and nothing it signed loads, but the node and the hub still start and can be sent the configuration that replaces it. That is an Ed25519 key, which every trust key was before DIVERGENCE 5.791, a key on another curve, or a line that will not parse at all (5.792). The warning is the only place the line is named, so read the log after changing this setting.",
	},
	"extension_require_signature": {
		Group:  "Extensions",
		Detail: "On by default. False permits an unsigned bundle for development and warns on every load, so a development setting cannot quietly become the production one.",
	},
	"exec_path": {
		Group:  "Node execution controls",
		Detail: "SPEC 25.4 asks that a spawned process get an explicit PATH, and without this it gets whatever started the program — rc.d, systemd, and an operator's shell each hand over a different one, so a state that works when you run it by hand fails under the service. Set to the whole search path, colon-separated; it replaces rather than extends. It applies to the program itself as well as to what it spawns, so `cmd.run`, the package providers, and the hub's git, gpg, and ssh all resolve binaries the same way. Empty inherits the environment's, falling back to a built-in list when there is none.",
	},
	"cmd_default_shell": {
		Group:  "Node execution controls",
		Detail: "Runs `cmd.run` through a shell by default, as Salt does, which is the default here. Turning it off takes an argument vector instead, which cannot be reinterpreted by anything — a command whose arguments come from pillar or a grain is then not a shell line, and the injection findings that follow from one do not apply. An estate that has quoted its `cmd.run` call sites, or converted them to `name` plus `args`, should turn it off; `shell: true` on a single state opts that state back in.",
	},
	"legacy_arg_parse": {
		Group:  "Node execution controls",
		Detail: "Restores Salt's YAML coercion of command line arguments, where `1.10` becomes a number and a version string is corrupted. On for a tree that relies on the coercion; off is correct.",
	},
	"output": {
		Group:  "Logging and diagnostics",
		Detail: "The format a command prints its result in when `--out` is not given: `nested`, `json`, `yaml`, `txt` or `quiet`. Salt's `output` setting, read here for the same reason.",
	},
	"log_level": {
		Group:  "Logging and diagnostics",
		Detail: "`error`, `warn`, `info`, `debug`, or `trace`. `info` records what happened; `debug` records why.",
	},
	"log_level_file": {
		Group:  "Logging and diagnostics",
		Detail: "A separate level for the file sink, so an estate can keep `info` on the console and `debug` on disk.",
	},
	"log_file": {
		Group:  "Logging and diagnostics",
		Detail: "Empty logs to stderr, which under a service manager means the journal. Set it when there is no journal to log to.",
	},
	"log_format": {
		Group:  "Logging and diagnostics",
		Detail: "`json` for anything that ships logs, `console` for a person reading them.",
	},
	"tracing": {
		Group:  "Logging and diagnostics",
		Detail: "`off` or `otlp`. On, a span is recorded for each job, each state and each file transfer, and exported to `tracing_endpoint` in OTLP over HTTP with JSON encoding. SPEC 26.3.",
	},
	"tracing_endpoint": {
		Group:  "Logging and diagnostics",
		Detail: "The collector's URL. The base is enough -- `/v1/traces` is appended when it is not already there. Read only when `tracing` is `otlp`.",
	},
	"tracing_sample_rate": {
		Group:  "Logging and diagnostics",
		Detail: "The fraction of traces recorded, 0 to 1. The decision is made once at the root and inherited by every span in the trace, so a sampled job is sampled all the way down. An explicit 0 is refused: it is `tracing: off` written in a way that looks like it is on.",
	},
}
