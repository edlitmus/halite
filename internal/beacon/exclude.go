package beacon

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/halostat/halostat/internal/regexcompat"
	"github.com/halostat/halostat/internal/value"
)

// pathExcludes is the `exclude` list of a file-notification beacon, in
// Salt's inotify shape, shared by the kqueue, inotify and fanotify beacons.
type pathExcludes struct {
	excludePrefix   []string
	excludePatterns []*regexp.Regexp
}

func (r *pathExcludes) excluded(path string) bool {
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

// addExclude reads one `exclude` item as Salt does: a mapping whose
// `regex` is true is a regular expression, a string with `*` is a glob
// in which `*` crosses directories (fnmatch, not filepath.Match), and
// anything else is a path prefix.
func (r *pathExcludes) addExclude(item any) error {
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
