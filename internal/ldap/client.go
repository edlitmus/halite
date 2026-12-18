package ldap

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Config is how an estate names its directory.
type Config struct {
	// Address is host:port. TLS is `ldaps` or `starttls`; there is no
	// plaintext mode.
	Address    string
	TLS        string
	CAFile     string
	ServerName string
	Timeout    time.Duration

	// BindDN and BindPassword are the service account this client
	// searches with, before the operator's own bind. A directory that
	// permits an anonymous search does not need one, but SPEC 23.3
	// refuses anonymous bind, so one is required.
	BindDN       string
	BindPassword string

	// UserBaseDN is where operators are looked for, and UserFilter is
	// how. `%s` in the filter is replaced with the escaped username.
	UserBaseDN string
	UserFilter string

	// GroupBaseDN and GroupFilter find the groups an operator is in by
	// searching, for a directory that does not publish `memberOf`.
	// `%s` is replaced with the operator's escaped DN.
	GroupBaseDN string
	GroupFilter string
	// GroupAttribute is the attribute on a group entry holding its
	// name. `cn` almost always.
	GroupAttribute string
	// MemberOfAttribute is the attribute on a user entry that lists
	// their groups directly, which is the cheaper path when the
	// directory publishes it.
	MemberOfAttribute string
	// NestedDepth is how far to follow a group's own memberships.
	// Active Directory needs this; a flat directory sets it to zero.
	NestedDepth int

	// RoleMap maps a group to roles in the RBAC policy. A group with no
	// entry grants nothing.
	RoleMap map[string][]string
	// PrincipalAttribute names the operator in the principal. Empty
	// uses the username they typed.
	PrincipalAttribute string
}

// Client authenticates against a directory.
type Client struct{ cfg Config }

// New checks a configuration and answers with a client.
//
// Everything is checked here rather than at the first login, because a
// directory misconfiguration discovered by the first operator to try it
// is discovered at the worst moment.
func New(cfg Config) (*Client, error) {
	if cfg.Address == "" {
		return nil, fmt.Errorf("an LDAP directory needs an address")
	}
	if cfg.TLS != TLSLDAPS && cfg.TLS != TLSStartTLS {
		return nil, fmt.Errorf("an LDAP directory needs `ldaps` or `starttls`; there is no plaintext mode")
	}
	if cfg.BindDN == "" || cfg.BindPassword == "" {
		return nil, fmt.Errorf("an LDAP directory needs a bind account; anonymous bind is refused (SPEC 23.3)")
	}
	if cfg.UserBaseDN == "" {
		return nil, fmt.Errorf("an LDAP directory needs a user base DN")
	}
	if cfg.UserFilter == "" {
		cfg.UserFilter = "(uid=%s)"
	}
	if !strings.Contains(cfg.UserFilter, "%s") {
		return nil, fmt.Errorf("the user filter has no `%%s` for the username: %q", cfg.UserFilter)
	}
	// Parsed once here so a filter that will not parse is a startup
	// failure rather than a login failure.
	if _, err := ParseFilter(fmt.Sprintf(cfg.UserFilter, "probe")); err != nil {
		return nil, fmt.Errorf("the user filter does not parse: %w", err)
	}
	if cfg.GroupFilter != "" {
		if !strings.Contains(cfg.GroupFilter, "%s") {
			return nil, fmt.Errorf("the group filter has no `%%s` for the user's DN: %q", cfg.GroupFilter)
		}
		if _, err := ParseFilter(fmt.Sprintf(cfg.GroupFilter, "probe")); err != nil {
			return nil, fmt.Errorf("the group filter does not parse: %w", err)
		}
		if cfg.GroupBaseDN == "" {
			return nil, fmt.Errorf("a group filter needs a group base DN")
		}
	}
	if cfg.GroupFilter == "" && cfg.MemberOfAttribute == "" {
		return nil, fmt.Errorf("an LDAP directory needs either a group filter or a memberOf attribute; " +
			"without one an operator is in no groups and can be granted nothing")
	}
	if cfg.MemberOfAttribute != "" && cfg.GroupBaseDN == "" {
		// memberOf lists every group the directory puts the user in,
		// wherever it sits, and the role map keys on the group's bare
		// name. Without a base to hold them to, a user who may create a
		// group anywhere in the tree names it after a mapped one.
		return nil, fmt.Errorf("reading groups from %s needs ldap_group_base_dn: only groups under it "+
			"are mapped to roles, so set it to the subtree that holds the groups the role map names",
			cfg.MemberOfAttribute)
	}
	if cfg.GroupAttribute == "" {
		cfg.GroupAttribute = "cn"
	}
	if len(cfg.RoleMap) == 0 {
		return nil, fmt.Errorf("an LDAP directory needs a role map; " +
			"a group with no mapping grants nothing, so nobody could log in")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	return &Client{cfg: cfg}, nil
}

// Identity is an authenticated operator.
type Identity struct {
	// Principal is `ldap:<name>`, the form the RBAC grammar accepts.
	Principal string
	DN        string
	Groups    []string
	Roles     []string
}

// Authenticate binds as the operator and resolves their groups.
//
// Three steps, in this order, and the order is the point:
//
//  1. Bind as the service account and find the operator's entry. The
//     username the operator typed never becomes part of a DN — it goes
//     into a filter, escaped — because a directory's DN syntax is not
//     something a login form should be able to write.
//  2. Bind as the operator's own DN with their password. This is the
//     authentication: the directory decides, not this client.
//  3. Resolve groups on the service account's connection, because an
//     operator often cannot read the group tree.
func (c *Client) Authenticate(username, password string) (*Identity, error) {
	if username == "" || password == "" {
		// Before the directory is touched. An empty password makes a
		// simple bind anonymous, which a directory answers success to.
		return nil, fmt.Errorf("a username and a password are both required: %w", ErrMalformedRequest)
	}

	conn, err := Dial(DialOptions{
		Address: c.cfg.Address, TLS: c.cfg.TLS, CAFile: c.cfg.CAFile,
		ServerName: c.cfg.ServerName, Timeout: c.cfg.Timeout,
	})
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if err := conn.Bind(c.cfg.BindDN, c.cfg.BindPassword, c.cfg.Timeout); err != nil {
		return nil, fmt.Errorf("this service could not bind to the directory: %w", err)
	}

	entry, err := c.findUser(conn, username)
	if err != nil {
		return nil, err
	}

	// The operator's own bind, on its own connection: a failed bind
	// leaves the connection unauthenticated, and reusing it for the
	// group search would search as nobody.
	if err := c.bindAs(entry.DN, password); err != nil {
		return nil, err
	}

	groups, err := c.resolveGroups(conn, entry)
	if err != nil {
		return nil, err
	}
	name := c.canonicalName(entry, username)
	if c.cfg.PrincipalAttribute != "" {
		if values := entry.Values(c.cfg.PrincipalAttribute); len(values) > 0 {
			name = values[0]
		}
	}
	return &Identity{
		Principal: "ldap:" + name,
		DN:        entry.DN,
		Groups:    groups,
		Roles:     MapRoles(groups, c.cfg.RoleMap),
	}, nil
}

// findUser resolves a username to exactly one entry.
//
// Exactly one: a filter that matches two accounts is a
// misconfiguration, and binding as whichever the directory listed first
// would authenticate one operator as another.
func (c *Client) findUser(conn *Conn, username string) (Entry, error) {
	filter, err := ParseFilter(fmt.Sprintf(c.cfg.UserFilter, Escape(username)))
	if err != nil {
		return Entry{}, err
	}
	attributes := []string{"dn"}
	if c.cfg.MemberOfAttribute != "" {
		attributes = append(attributes, c.cfg.MemberOfAttribute)
	}
	if c.cfg.PrincipalAttribute != "" {
		attributes = append(attributes, c.cfg.PrincipalAttribute)
	}
	if attr := filterNameAttribute(c.cfg.UserFilter); attr != "" {
		attributes = append(attributes, attr)
	}

	entries, err := conn.Search(SearchRequest{
		BaseDN: c.cfg.UserBaseDN, Scope: ScopeWholeSubtree, Filter: filter,
		Attributes: attributes, SizeLimit: 2, TimeLimit: int(c.cfg.Timeout.Seconds()),
	}, c.cfg.Timeout)
	if err != nil {
		return Entry{}, err
	}
	switch len(entries) {
	case 0:
		return Entry{}, ErrNoSuchUser
	case 1:
		return entries[0], nil
	}
	return Entry{}, fmt.Errorf("the user filter matched %d entries; it must match one", len(entries))
}

// canonicalName is the entry's own spelling of the name the operator
// typed: its value of the attribute the user filter matched them by.
//
// The username as typed was the principal. A directory matches uid
// without regard to case or surrounding space, so `ED` and ` ed` logged
// in as the entry `ed` and were issued tokens for `ldap:ED` and
// `ldap: ed`, which `token revoke --principal ldap:ed` did not touch
// (finding 84 of the 2026-12-10 audit, DIVERGENCE 5.907).
//
// When the entry has several values, the one that matches what was
// typed, ignoring case and space, is taken. When the filter names no
// single attribute for the name, the name as typed is kept, as before.
func (c *Client) canonicalName(entry Entry, username string) string {
	attr := filterNameAttribute(c.cfg.UserFilter)
	if attr == "" {
		return username
	}
	values := entry.Values(attr)
	typed := strings.TrimSpace(username)
	for _, v := range values {
		if strings.EqualFold(strings.TrimSpace(v), typed) {
			return v
		}
	}
	if len(values) == 1 {
		return values[0]
	}
	return username
}

// filterNameAttribute is the attribute a user filter compares the
// username with: `uid` in `(&(objectClass=person)(uid=%s))`, or "" when
// there is no `(attr=%s)` in it.
func filterNameAttribute(filter string) string {
	i := strings.Index(filter, "=%s)")
	if i < 0 {
		return ""
	}
	open := strings.LastIndex(filter[:i], "(")
	if open < 0 {
		return ""
	}
	attr := filter[open+1 : i]
	if attr == "" || strings.ContainsAny(attr, "()&|!=*") {
		return ""
	}
	return attr
}

// ErrNoSuchUser is a username the directory does not have.
//
// Distinct from a wrong password inside this package and indistinguishable
// outside it: the caller reports one message for both, and the
// difference goes to the log.
var ErrNoSuchUser = fmt.Errorf("no such user in the directory")

// bindAs makes a second connection and binds as the operator.
func (c *Client) bindAs(dn, password string) error {
	conn, err := Dial(DialOptions{
		Address: c.cfg.Address, TLS: c.cfg.TLS, CAFile: c.cfg.CAFile,
		ServerName: c.cfg.ServerName, Timeout: c.cfg.Timeout,
	})
	if err != nil {
		return err
	}
	defer conn.Close()
	return conn.Bind(dn, password, c.cfg.Timeout)
}

// resolveGroups collects an operator's groups by both routes SPEC 23.3
// names, and follows nested memberships to the configured depth.
func (c *Client) resolveGroups(conn *Conn, entry Entry) ([]string, error) {
	seen := map[string]bool{}
	var names []string
	add := func(name string) {
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		names = append(names, name)
	}

	// `memberOf` holds DNs; the name is the first RDN's value. Only a
	// group under the group base counts.
	//
	// It used to be every DN, and the role map keys on the bare name, so
	// a user allowed to create a group anywhere in the directory (a
	// delegated OU in Active Directory, say) named one after a mapped
	// group, joined it, and had that group's roles: job dispatch as root,
	// if the operator mapped one that grants it. Finding 83 of the
	// 2026-12-10 audit. The group search was already confined to the base
	// by its own scope; this holds memberOf to the same subtree, so a
	// group outside it is neither a name here nor followed for nesting.
	frontier := []string{}
	for _, dn := range entry.Values(c.cfg.MemberOfAttribute) {
		if !dnUnder(dn, c.cfg.GroupBaseDN) {
			continue
		}
		add(groupName(dn))
		frontier = append(frontier, dn)
	}

	// A group search finds what `memberOf` does not publish.
	if c.cfg.GroupFilter != "" {
		found, err := c.searchGroups(conn, entry.DN)
		if err != nil {
			return nil, err
		}
		for _, g := range found {
			add(g.name)
			frontier = append(frontier, g.dn)
		}
	}

	// Nested groups: a group is a member of a group. Active Directory
	// needs this and a flat directory sets the depth to zero.
	for depth := 0; depth < c.cfg.NestedDepth && len(frontier) > 0; depth++ {
		var next []string
		for _, dn := range frontier {
			if c.cfg.GroupFilter == "" {
				break
			}
			found, err := c.searchGroups(conn, dn)
			if err != nil {
				return nil, err
			}
			for _, g := range found {
				if seen[g.name] {
					// A cycle. Directories have them, and following
					// one forever is how this becomes a hang rather
					// than a login.
					continue
				}
				add(g.name)
				next = append(next, g.dn)
			}
		}
		frontier = next
	}

	sort.Strings(names)
	return names, nil
}

type groupEntry struct{ dn, name string }

func (c *Client) searchGroups(conn *Conn, memberDN string) ([]groupEntry, error) {
	filter, err := ParseFilter(fmt.Sprintf(c.cfg.GroupFilter, Escape(memberDN)))
	if err != nil {
		return nil, err
	}
	entries, err := conn.Search(SearchRequest{
		BaseDN: c.cfg.GroupBaseDN, Scope: ScopeWholeSubtree, Filter: filter,
		Attributes: []string{c.cfg.GroupAttribute}, SizeLimit: 500,
		TimeLimit: int(c.cfg.Timeout.Seconds()),
	}, c.cfg.Timeout)
	if err != nil {
		return nil, err
	}
	out := make([]groupEntry, 0, len(entries))
	for _, e := range entries {
		name := groupName(e.DN)
		if values := e.Values(c.cfg.GroupAttribute); len(values) > 0 {
			name = values[0]
		}
		out = append(out, groupEntry{dn: e.DN, name: name})
	}
	return out, nil
}

// dnUnder reports whether dn names an entry below base: base's RDNs are
// the last of dn's, and dn has at least one more. RDNs are compared as a
// directory does for the common attribute types: the type and the value
// without case, and without the spaces around `,` and `=` that some
// directories write and others do not. An escaped `,` is part of its
// value, not a separator.
//
// An entry that is the base itself is not under it: a group base names
// the container, not a group.
func dnUnder(dn, base string) bool {
	d, b := rdns(dn), rdns(base)
	if len(b) == 0 || len(d) <= len(b) {
		return false
	}
	offset := len(d) - len(b)
	for i := range b {
		if d[offset+i] != b[i] {
			return false
		}
	}
	return true
}

// rdns splits a DN into its RDNs, each normalised for dnUnder. An empty
// DN has none.
func rdns(dn string) []string {
	if strings.TrimSpace(dn) == "" {
		return nil
	}
	var out []string
	var cur strings.Builder
	escaped := false
	for _, r := range dn {
		switch {
		case escaped:
			cur.WriteRune(r)
			escaped = false
		case r == '\\':
			cur.WriteRune(r)
			escaped = true
		case r == ',':
			out = append(out, normalRDN(cur.String()))
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	return append(out, normalRDN(cur.String()))
}

func normalRDN(rdn string) string {
	attr, value, ok := strings.Cut(rdn, "=")
	if !ok {
		return strings.ToLower(strings.TrimSpace(rdn))
	}
	return strings.ToLower(strings.TrimSpace(attr)) + "=" + strings.ToLower(strings.TrimSpace(value))
}

// groupName reads the value of a DN's first RDN, which is a group's
// name in every directory layout this supports.
func groupName(dn string) string {
	first, _, _ := strings.Cut(dn, ",")
	_, value, ok := strings.Cut(first, "=")
	if !ok {
		return strings.TrimSpace(first)
	}
	return strings.TrimSpace(value)
}

// MapRoles turns directory groups into roles in the RBAC policy.
//
// A group with no entry grants nothing, for the reason it does in
// SPEC 23.4's mapping: the directory is not this estate's authorization
// model, and a group appearing there must not become a role here.
//
// The match is exact, in the case the directory answered. It used to
// fold case, on the ground that Active Directory does; but a directory
// that tells `Admins` from `admins` then granted both the role written
// for one, and the group name is the one string here that an attacker
// with any rights in the directory can choose. Salt's eauth does the
// same exact comparison (`match.rstrip("%") in groups`, no lower() or
// casefold, checked in salt/utils/minions.py on 2026-10-27), so a tree
// carried over from Salt keeps its meaning. DIVERGENCE 5.449.
func MapRoles(groups []string, table map[string][]string) []string {
	if len(table) == 0 {
		return nil
	}
	seen := map[string]bool{}
	for _, group := range groups {
		for _, role := range table[group] {
			seen[role] = true
		}
	}
	out := make([]string, 0, len(seen))
	for role := range seen {
		out = append(out, role)
	}
	sort.Strings(out)
	return out
}

// UnmappedGroups is which of an operator's groups mapped to nothing.
func UnmappedGroups(groups []string, table map[string][]string) []string {
	var out []string
	for _, group := range groups {
		if len(MapRoles([]string{group}, table)) == 0 {
			out = append(out, group)
		}
	}
	return out
}
