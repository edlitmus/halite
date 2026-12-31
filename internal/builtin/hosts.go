package builtin

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/exec"
	"github.com/halostat/halostat/internal/signature"
	"github.com/halostat/halostat/internal/states"
	"github.com/halostat/halostat/internal/value"
)

// HostsPath is the file the hosts module manages. It is a variable so a
// test can point it somewhere harmless.
var HostsPath = "/etc/hosts"

// registerHosts installs the hosts module and the host state.
//
// The file is parsed and rewritten rather than pattern-matched, because
// /etc/hosts is one of the few files where a careless regular expression
// can take a machine off the network.
func registerHosts(r *Registries) {
	r.Exec.Add(
		exec.Module{
			Sig: signature.Signature{
				Module: "hosts", Function: "list_hosts",
				Doc:      "Return the hosts file as a mapping of address to names.",
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				entries, err := readHosts()
				if err != nil {
					return nil, err
				}
				out := value.NewMap(len(entries))
				for _, e := range entries {
					names := make([]any, len(e.Names))
					for i, n := range e.Names {
						names[i] = n
					}
					out.Set(e.Address, names)
				}
				return out, nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "hosts", Function: "get_ip",
				Doc:      "Return the address the hosts file gives a name, or an empty string.",
				Params:   []signature.Param{req("host", signature.String, "The name to look up.")},
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				entries, err := readHosts()
				if err != nil {
					return nil, err
				}
				want := states.Str(args, "host", "")
				for _, e := range entries {
					for _, n := range e.Names {
						if n == want {
							return e.Address, nil
						}
					}
				}
				return "", nil
			},
		},
		exec.Module{
			Sig: signature.Signature{
				Module: "hosts", Function: "has_pair",
				Doc: "Report whether the hosts file already maps an address to a name.",
				Params: []signature.Param{
					req("ip", signature.String, "The address."),
					req("alias", signature.String, "The name."),
				},
				TestMode: signature.TestNotApplicable,
				Section:  "15.2",
			},
			Fn: func(c *exec.Context, args *value.Map) (any, error) {
				entries, err := readHosts()
				if err != nil {
					return nil, err
				}
				ip, alias := states.Str(args, "ip", ""), states.Str(args, "alias", "")
				for _, e := range entries {
					if e.Address != ip {
						continue
					}
					for _, n := range e.Names {
						if n == alias {
							return true, nil
						}
					}
				}
				return false, nil
			},
		},
	)

	r.States.Add(
		states.Module{
			Sig: signature.Signature{
				Module: "host", Function: "present",
				Doc: "Ensure the hosts file maps an address to one or more names.",
				Params: []signature.Param{
					nameParam("The name. Defaults to the state ID."),
					opt("names", signature.List, nil, "Several names for one address."),
					req("ip", signature.Any,
						"The address, or several. Salt takes \"a single IP or a list of IP addresses\", and a "+
							"tree reaches for the list form as soon as it resolves a name: `dnsutil.A` returns one."),
					opt("clean", signature.Bool, false, "Remove the names from any other address first."),
				},
				Mutates:    true,
				TestMode:   signature.TestReliable,
				Privileges: []string{"root"},
				Section:    "15.5",
			},
			Fn: hostPresent,
		},
		states.Module{
			Sig: signature.Signature{
				Module: "host", Function: "absent",
				Doc: "Ensure the hosts file does not map an address to a name.",
				Params: []signature.Param{
					nameParam("The name. Defaults to the state ID."),
					opt("names", signature.List, nil, "Several names."),
					opt("ip", signature.String, "", "Restrict the removal to one address."),
				},
				Mutates:    true,
				TestMode:   signature.TestReliable,
				Privileges: []string{"root"},
				Section:    "15.5",
			},
			Fn: hostAbsent,
		},
	)
}

// hostEntry is one address and the names mapped to it.
type hostEntry struct {
	Address string
	Names   []string
	// Comment is the trailing comment, preserved so a rewrite does not
	// destroy an operator's note.
	Comment string
	// Raw holds a line that is not an entry — a comment or a blank — so
	// the file's shape survives a rewrite.
	Raw string
}

func readHosts() ([]hostEntry, error) {
	b, err := os.ReadFile(HostsPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	return parseHosts(string(b)), nil
}

func parseHosts(text string) []hostEntry {
	var out []hostEntry
	for _, line := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			out = append(out, hostEntry{Raw: line})
			continue
		}
		body, comment := trimmed, ""
		if i := strings.IndexByte(trimmed, '#'); i >= 0 {
			body, comment = strings.TrimSpace(trimmed[:i]), strings.TrimSpace(trimmed[i+1:])
		}
		fields := strings.Fields(body)
		if len(fields) < 2 {
			out = append(out, hostEntry{Raw: line})
			continue
		}
		out = append(out, hostEntry{Address: fields[0], Names: fields[1:], Comment: comment})
	}
	return out
}

func renderHosts(entries []hostEntry) string {
	var b strings.Builder
	for _, e := range entries {
		if e.Address == "" {
			b.WriteString(e.Raw)
			b.WriteByte('\n')
			continue
		}
		if len(e.Names) == 0 {
			// An address with no names left is dropped rather than
			// written as a dangling line.
			continue
		}
		b.WriteString(e.Address)
		b.WriteByte('\t')
		b.WriteString(strings.Join(e.Names, " "))
		if e.Comment != "" {
			b.WriteString("\t# ")
			b.WriteString(e.Comment)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// hostsFieldsValid refuses an address or a name that would not stay one
// field of one line once renderHosts wrote it (issue 321, the M-45 class).
//
// Both writers -- host.present and dnsutil.hosts_append -- wrote what they
// were given, and parseHosts reads a line by splitting on whitespace and
// cutting at `#`. So a newline in a name added a mapping of its own to
// /etc/hosts, which every resolver on the machine consults before DNS; a
// space or a tab made one name two; and a `#` made the rest of the line a
// comment, so the write reported success and the next read disagreed with
// it, on every run. The test for whitespace is unicode.IsSpace because
// that is what strings.Fields, and so parseHosts, splits on: a check
// narrower than the reader is a check the reader can be walked around.
// A control character is refused as well, since no address or name holds
// one and the C library's reader is not this one.
//
// It is checked before the file is read, so a dry run refuses exactly as
// the real one does. host.absent and hosts_remove are not checked: they
// only compare what they are given against what was parsed, and a name
// holding a newline matches nothing.
func hostsFieldsValid(path string, addresses, names []string) error {
	check := func(kind, s string) error {
		for _, r := range s {
			if unicode.IsSpace(r) || unicode.IsControl(r) || r == '#' {
				return fmt.Errorf("the %s %q holds %q, which would end its field or its line in %s",
					kind, s, r, path)
			}
		}
		return nil
	}
	for _, a := range addresses {
		if err := check("address", a); err != nil {
			return err
		}
	}
	for _, n := range names {
		if err := check("name", n); err != nil {
			return err
		}
	}
	return nil
}

// hostNames reads the name or names a host state is about.
func hostNames(args *value.Map) []string {
	if names := states.Strings(args, "names"); len(names) > 0 {
		return names
	}
	if n := states.Str(args, "name", ""); n != "" {
		return []string{n}
	}
	return nil
}

func hostPresent(c *exec.Context, args *value.Map) (states.Result, error) {
	addresses := hostAddresses(args)
	names := hostNames(args)
	if len(addresses) == 0 || len(names) == 0 {
		return states.False("This state needs an address and at least one name."), nil
	}
	if err := hostsFieldsValid(HostsPath, addresses, names); err != nil {
		return states.False(err.Error()), nil
	}

	entries, err := readHosts()
	if err != nil {
		return states.False(fmt.Sprintf("%s could not be read: %v", HostsPath, err)), nil
	}
	before := renderHosts(entries)

	if states.Bool(args, "clean", false) {
		entries = removeNamesFrom(entries, names, "")
	}

	for _, ip := range addresses {
		found := false
		for i := range entries {
			if entries[i].Address != ip {
				continue
			}
			found = true
			for _, n := range names {
				if !containsString(entries[i].Names, n) {
					entries[i].Names = append(entries[i].Names, n)
				}
			}
			break
		}
		if !found {
			entries = append(entries, hostEntry{Address: ip, Names: names})
		}
	}

	after := renderHosts(entries)
	shown := strings.Join(addresses, ", ")
	if before == after {
		return states.True(fmt.Sprintf("%s already maps %s to %s.", HostsPath, shown, strings.Join(names, ", "))), nil
	}

	changes := value.NewMap(len(addresses))
	for _, ip := range addresses {
		changes.Set(ip, states.Change(addressNames(parseHosts(before), ip), addressNames(entries, ip)))
	}
	if c.Test {
		return states.WouldChange(
			fmt.Sprintf("%s would map %s to %s.", HostsPath, shown, strings.Join(names, ", ")), changes), nil
	}
	if err := writeConfigFile(HostsPath, []byte(after), 0o644); err != nil {
		return states.False(fmt.Sprintf("%s could not be written: %v", HostsPath, err)), nil
	}
	return states.Changed(
		fmt.Sprintf("%s now maps %s to %s.", HostsPath, shown, strings.Join(names, ", ")), changes), nil
}

// hostAddresses reads `ip` in both the forms Salt accepts: one address,
// or a list of them. A tree reaches for the list as soon as it resolves a
// name, because `dnsutil.A` returns one -- which is exactly how the
// estate's own hostname state writes it.
func hostAddresses(args *value.Map) []string {
	v, ok := args.Get("ip")
	if !ok {
		return nil
	}
	if s, ok := v.(string); ok {
		if s = strings.TrimSpace(s); s != "" {
			return []string{s}
		}
		return nil
	}
	var out []string
	for _, item := range states.Strings(args, "ip") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func hostAbsent(c *exec.Context, args *value.Map) (states.Result, error) {
	names := hostNames(args)
	if len(names) == 0 {
		return states.False("This state needs at least one name."), nil
	}
	entries, err := readHosts()
	if err != nil {
		return states.False(fmt.Sprintf("%s could not be read: %v", HostsPath, err)), nil
	}
	before := renderHosts(entries)
	entries = removeNamesFrom(entries, names, states.Str(args, "ip", ""))
	after := renderHosts(entries)

	if before == after {
		return states.True(fmt.Sprintf("%s already has no entry for %s.", HostsPath, strings.Join(names, ", "))), nil
	}
	changes := value.MapOf("removed", strings.Join(names, ", "))
	if c.Test {
		return states.WouldChange(
			fmt.Sprintf("%s would drop %s.", HostsPath, strings.Join(names, ", ")), changes), nil
	}
	if err := writeConfigFile(HostsPath, []byte(after), 0o644); err != nil {
		return states.False(fmt.Sprintf("%s could not be written: %v", HostsPath, err)), nil
	}
	return states.Changed(fmt.Sprintf("%s dropped %s.", HostsPath, strings.Join(names, ", ")), changes), nil
}

// removeNamesFrom drops names from every entry, or from one address when
// restrictTo is set.
func removeNamesFrom(entries []hostEntry, names []string, restrictTo string) []hostEntry {
	out := make([]hostEntry, 0, len(entries))
	for _, e := range entries {
		if e.Address == "" || (restrictTo != "" && e.Address != restrictTo) {
			out = append(out, e)
			continue
		}
		kept := make([]string, 0, len(e.Names))
		for _, n := range e.Names {
			if !containsString(names, n) {
				kept = append(kept, n)
			}
		}
		e.Names = kept
		if len(kept) == 0 {
			continue
		}
		out = append(out, e)
	}
	return out
}

func addressNames(entries []hostEntry, ip string) string {
	for _, e := range entries {
		if e.Address == ip {
			return strings.Join(e.Names, " ")
		}
	}
	return ""
}

func containsString(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}

// readLines reads a file into lines, returning nothing when it is absent.
// Several modules read a system file this way.
func readLines(path string) []string {
	b, err := atomicfile.Read(path)
	if err != nil {
		return nil
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}

// ---- dnsutil's view of the same file ----
//
// Salt puts three hosts functions on `dnsutil` as well as the `hosts`
// module, and they take a path rather than assuming the system's. They
// share this file's parser, so a comment or a blank line survives a
// rewrite here exactly as it does there.

// readHostsFrom reads a named hosts file, or the system's when the name
// is empty.
func readHostsFrom(path string) ([]hostEntry, error) {
	if path == "" {
		return readHosts()
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	return parseHosts(string(b)), nil
}

// hostsEntryNames reads the `entries` argument in both the forms Salt's
// callers use: its own comma-separated string, and the list a tree is
// more likely to have in hand.
func hostsEntryNames(args *value.Map) []string {
	v, ok := args.Get("entries")
	if !ok {
		return nil
	}
	var raw []string
	if s, isString := v.(string); isString {
		raw = strings.Split(s, ",")
	} else {
		raw = states.Strings(args, "entries")
	}
	var out []string
	for _, n := range raw {
		if n = strings.TrimSpace(n); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// hostsTarget is the file a dnsutil hosts function works on: the
// system's, whether `hostsfile` is left out or names it. Any other path
// is refused.
//
// Salt takes any path here, and this did too. But what makes a hosts
// line harmless is the file it lands in, not the line: hostsFieldsValid
// keeps an address and each name to one whitespace-free token, and
// `ALL ALL=(ALL)NOPASSWD:ALL` is two such tokens. With the path open,
// hosts_append wrote that into a sudoers.d file as root, or a key into
// root's authorized_keys; hosts_remove rewrote any file it could parse;
// and parse_hosts read any file as root and answered with every line of
// two or more fields, split into a key and the rest: `bindpw s3cret` in
// an LDAP client's config, say. (A line of one field, such as a line of
// a PEM key, is dropped, which is all that kept those out.) None of
// the three is arbitrary_code, so a grant of dnsutil.* covered all of
// it (DIVERGENCE 5.845).
//
// Marking them arbitrary_code instead would have closed the writes and
// taken /etc/hosts out of every wildcard grant with them, which the
// hosts module and host states edit without it. A tree that kept a
// second hosts file for a chroot or a container loses this; file.*
// is the module that writes a file somewhere else, and it is
// arbitrary_code for this reason.
//
// The comparison is of cleaned paths, not of files: a link to the hosts
// file under another name is refused, which is the safe direction.
func hostsTarget(fn string, args *value.Map) (string, error) {
	p := states.Str(args, "hostsfile", "")
	if p == "" || filepath.Clean(p) == filepath.Clean(HostsPath) {
		return HostsPath, nil
	}
	return "", fmt.Errorf("dnsutil.%s manages %s only; hostsfile %q is refused, since a hosts line is harmless only in a hosts file (file.* writes other files)", fn, HostsPath, p)
}

func hostsAppend(c *exec.Context, args *value.Map) (any, error) {
	path, err := hostsTarget("hosts_append", args)
	if err != nil {
		return nil, err
	}
	addr := strings.TrimSpace(states.Str(args, "ip_addr", ""))
	names := hostsEntryNames(args)
	if addr == "" || len(names) == 0 {
		return nil, fmt.Errorf("dnsutil.hosts_append needs an address and at least one name")
	}
	if err := hostsFieldsValid(path, []string{addr}, names); err != nil {
		return nil, err
	}

	entries, err := readHostsFrom(path)
	if err != nil {
		return nil, err
	}

	// Names this address already has are not added again, which is what
	// keeps a second call from doubling the line.
	var have []string
	for _, e := range entries {
		if e.Address == addr {
			have = append(have, e.Names...)
		}
	}
	var adding []string
	for _, n := range names {
		if !containsString(have, n) && !containsString(adding, n) {
			adding = append(adding, n)
		}
	}
	if len(adding) == 0 {
		return fmt.Sprintf("No additional hosts were added to %s", path), nil
	}

	if c.Test {
		// Everything above is a read, so the line it would add is known
		// exactly; the write is the only step a dry run skips. This is
		// what lets the signature claim reliable, which it could not
		// while the write happened either way.
		return fmt.Sprintf("The following line would be added to %s:\n%s %s",
			path, addr, strings.Join(adding, " ")), nil
	}
	entries = append(entries, hostEntry{Address: addr, Names: adding})
	if err := writeConfigFile(path, []byte(renderHosts(entries)), 0o644); err != nil {
		return nil, err
	}
	return fmt.Sprintf("The following line was added to %s:\n%s %s",
		path, addr, strings.Join(adding, " ")), nil
}

func hostsRemove(c *exec.Context, args *value.Map) (any, error) {
	path, err := hostsTarget("hosts_remove", args)
	if err != nil {
		return nil, err
	}
	names := hostsEntryNames(args)
	if len(names) == 0 {
		return nil, fmt.Errorf("dnsutil.hosts_remove needs at least one name")
	}
	entries, err := readHostsFrom(path)
	if err != nil {
		return nil, err
	}
	// removeNamesFrom drops an address left with no names, which is what
	// Salt means by "if doing so will leave a line containing only an IP
	// address, then the line will be deleted".
	before := renderHosts(entries)
	entries = removeNamesFrom(entries, names, "")
	if c.Test {
		// Whether the file would change, as file.remove answers whether
		// there is anything to remove. The real call returns true either
		// way, which is Salt's answer and is kept.
		return before != renderHosts(entries), nil
	}
	if err := writeConfigFile(path, []byte(renderHosts(entries)), 0o644); err != nil {
		return nil, err
	}
	return true, nil
}
