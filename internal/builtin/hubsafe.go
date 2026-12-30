package builtin

import "github.com/halostat/halostat/internal/exec"

// hubSafe is SPEC 25.5's hub dispatcher: the functions a template
// rendered on the hub -- a pillar SLS, or a pillar top -- may call
// through `salt`.
//
// The test for a place on this list is what the function touches, read
// in its body, not what its signature declares. Every entry reads only
// the exec.Context the hub builds for the node being compiled (its
// grains, its partial pillar, and the redacted configuration a template
// already sees as `opts`) or computes from its own arguments. None
// reads or writes the hub's filesystem, opens a connection, or reports
// anything about the hub host.
//
// Left out, against SPEC 25.5's own list, and why:
//
//   - `data.*`. SPEC names it, but the data store is a file on the
//     machine the function runs on, so on the hub `data.set` writes the
//     hub's disk and `data.get` reads it: the side effect the same
//     paragraph says the hub dispatcher must not have. DIVERGENCE 5.813.
//   - `network.*`. SPEC names "network calculation helpers", and this
//     build has none: `connect` opens a connection from the hub, and
//     `get_hostname`, `interfaces`, `ip_addrs` and `ip_addrs6` describe
//     the hub host, not the node the pillar is for.
//   - `hashutil.digest_file`. It hashes any path it is given, on the
//     hub.
//   - `grains.set`, `grains.present`, `grains.absent`, `pillar.refresh`:
//     writes, or a request to the hub from inside the hub's own compile.
//   - `http.query`, which SPEC allows only "if explicitly enabled", and
//     there is no setting that enables it.
//   - The runners SPEC allows "the caller is permitted": a pillar compile
//     has no caller with a role. It is compiled for a node.
//
// `defaults.*` is here and SPEC does not name it. It merges and copies
// mappings it is handed, which is what a pillar file does with
// `defaults.merge` in a Salt estate, and it meets the paragraph's test.
//
// TestHubSafeTouchesNothingOnTheHub holds each entry to that test as far
// as a signature can: nothing here mutates, runs arbitrary code, needs a
// privilege or takes a path.
var hubSafe = []string{
	"grains.items", "grains.get", "grains.item", "grains.has_value", "grains.equals", "grains.filter_by",
	"pillar.items", "pillar.raw", "pillar.get", "pillar.keys",
	"config.get", "config.option", "config.values",
	"hashutil.sha256", "hashutil.sha512", "hashutil.md5", "hashutil.sha1",
	"hashutil.base64_encodestring", "hashutil.base64_decodestring",
	"hashutil.hmac_signature", "hashutil.hmac_compute",
	"random.get_str", "random.hash", "random.seed",
	"defaults.merge", "defaults.update", "defaults.deepcopy",
}

// HubSafe returns the execution registry a template rendered on the hub
// is given: hubSafe and nothing else. It panics if a name on the list is
// not registered, which can only happen when a function is renamed or
// removed under it, and that is a defect for the build's tests to find
// rather than a function the hub quietly stops offering.
func HubSafe() *exec.Registry {
	r, err := New().Exec.Only(
		"a template rendered on the hub is given only functions with no effect on the hub host (SPEC section 25.5)",
		hubSafe...)
	if err != nil {
		panic(err)
	}
	return r
}
