package beacon

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/edlitmus/halite/internal/regexcompat"
	"github.com/edlitmus/halite/internal/value"
)

// The configuration the file-notification beacons share: `kqueue` on
// FreeBSD and macOS, `inotify` on Linux. It is Salt's inotify beacon's,
// a mapping of path to `mask`, `recurse`, `auto_add` and `exclude`, so a
// configuration moves between the two with the beacon's name and its
// mask names changed. Only the mask names differ, because each is the
// kernel's own.

// watchRoot is one configured path.
type watchRoot struct {
	path            string
	mask            map[string]bool
	recurse         bool
	autoAdd         bool
	excludePrefix   []string
	excludePatterns []*regexp.Regexp
}

func (r *watchRoot) excluded(path string) bool {
	for _, p := range r.excludePrefix {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	for _, re := range r.excludePatterns {
		if re.MatchString(path) {
			return true
		}
	}
	return false
}

// readWatchRoots reads `files` for the beacon named, whose masks are
// masks and whose default is defaults.
func readWatchRoots(in *Instance, beacon string, masks, defaults []string) ([]*watchRoot, error) {
	// A setting taken and not used would be trusted for years, so
	// anything beside `files` is refused. Salt's `coalesce` is the one an
	// old configuration carries.
	for _, e := range in.Args.Entries() {
		switch key := value.KeyString(e.Key); key {
		case "files":
		case "coalesce":
			return nil, fmt.Errorf("the %s beacon does not take Salt's `coalesce`; `coalesce_window` collapses identical events for every beacon", beacon)
		default:
			return nil, fmt.Errorf("%q is not a setting of the %s beacon; it takes `files`, and the controls every beacon takes", key, beacon)
		}
	}
	raw, ok := in.Arg("files")
	if !ok {
		return nil, fmt.Errorf("the %s beacon needs `files`, a mapping of path to its settings", beacon)
	}
	files, ok := raw.(*value.Map)
	if !ok || files.Len() == 0 {
		return nil, fmt.Errorf("`files` is a mapping of path to its settings, as `/etc/nginx: {mask: [%s]}`", defaults[len(defaults)-1])
	}
	var roots []*watchRoot
	for _, e := range files.Entries() {
		path := filepath.Clean(value.KeyString(e.Key))
		if !filepath.IsAbs(path) {
			return nil, fmt.Errorf("%s: the %s beacon watches absolute paths", path, beacon)
		}
		root := &watchRoot{path: path, mask: map[string]bool{}}
		for _, m := range defaults {
			root.mask[m] = true
		}
		settings, _ := e.Val.(*value.Map)
		if e.Val != nil && settings == nil {
			return nil, fmt.Errorf("%s: its settings are a mapping of mask, recurse, auto_add and exclude", path)
		}
		if settings != nil {
			if err := root.read(settings, beacon, masks); err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
		}
		roots = append(roots, root)
	}
	return roots, nil
}

func (r *watchRoot) read(settings *value.Map, beacon string, masks []string) error {
	known := map[string]bool{}
	for _, m := range masks {
		known[m] = true
	}
	sorted := append([]string(nil), masks...)
	sort.Strings(sorted)
	names := strings.Join(sorted, ", ")
	for _, e := range settings.Entries() {
		switch key := value.KeyString(e.Key); key {
		case "mask":
			list, ok := e.Val.([]any)
			if !ok {
				return fmt.Errorf("`mask` is a list of %s", names)
			}
			r.mask = map[string]bool{}
			for _, n := range list {
				name := value.KeyString(n)
				if !known[name] {
					return fmt.Errorf("%q is not a mask of the %s beacon; the masks are %s", name, beacon, names)
				}
				r.mask[name] = true
			}
		case "recurse":
			r.recurse = value.Truthy(e.Val)
		case "auto_add":
			r.autoAdd = value.Truthy(e.Val)
		case "exclude":
			list, ok := e.Val.([]any)
			if !ok {
				return fmt.Errorf("`exclude` is a list of paths, globs, or `{pattern: {regex: true}}`")
			}
			for _, item := range list {
				if err := r.addExclude(item); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("%q is not a %s setting; the settings are mask, recurse, auto_add and exclude", key, beacon)
		}
	}
	return nil
}

// addExclude reads one `exclude` item as Salt does: a mapping whose
// `regex` is true is a regular expression, a string with `*` is a glob
// in which `*` crosses directories (fnmatch, not filepath.Match), and
// anything else is a path prefix.
func (r *watchRoot) addExclude(item any) error {
	if m, ok := item.(*value.Map); ok {
		for _, e := range m.Entries() {
			pattern := value.KeyString(e.Key)
			opts, _ := e.Val.(*value.Map)
			isRegex := false
			if opts != nil {
				if v, ok := opts.Get("regex"); ok {
					isRegex = value.Truthy(v)
				}
			}
			if !isRegex {
				return r.addExclude(pattern)
			}
			re, err := regexcompat.Compile(pattern)
			if err != nil {
				return fmt.Errorf("exclude %q: %w", pattern, err)
			}
			r.excludePatterns = append(r.excludePatterns, re)
		}
		return nil
	}
	s := value.KeyString(item)
	if !strings.Contains(s, "*") {
		r.excludePrefix = append(r.excludePrefix, s)
		return nil
	}
	// shortcut: only `*` and `?` are translated, not fnmatch's [seq]; add
	// it if a configuration needs it.
	quoted := regexp.QuoteMeta(s)
	quoted = strings.ReplaceAll(quoted, `\*`, ".*")
	quoted = strings.ReplaceAll(quoted, `\?`, ".")
	r.excludePatterns = append(r.excludePatterns, regexp.MustCompile("^"+quoted+"$"))
	return nil
}
