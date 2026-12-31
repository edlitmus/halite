package pki

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/halostat/halostat/internal/atomicfile"
)

// UndoStep is one thing UndoLayout did, or in a dry run would do, to one file.
type UndoStep struct {
	Kind string // "moved" or "removed duplicate"
	Role Role
	Name string
}

func (s UndoStep) String() string {
	if s.Kind == "moved" {
		return fmt.Sprintf("moved %s/%s to %s", s.Role, s.Name, s.Name)
	}
	return fmt.Sprintf("removed %s/%s (identical to %s, already at the top level)", s.Role, s.Name, s.Name)
}

// Planned is String for a dry run.
func (s UndoStep) Planned() string {
	if s.Kind == "moved" {
		return fmt.Sprintf("would move %s/%s to %s", s.Role, s.Name, s.Name)
	}
	return fmt.Sprintf("would remove %s/%s (identical to %s, already at the top level)", s.Role, s.Name, s.Name)
}

// UndoReport is what UndoLayout did. Empty means the directory was already
// flat.
type UndoReport struct {
	Steps []UndoStep
	// Left is each file left inside a role directory, with the reason.
	Left []string
	// RemovedDirs are the role directories that were empty afterwards.
	RemovedDirs []string
	// KeptDirs are the role directories that still hold something in Left.
	KeptDirs []string
}

// Nothing reports that the directory was already in the old flat layout.
func (r UndoReport) Nothing() bool {
	return len(r.Steps) == 0 && len(r.Left) == 0 && len(r.RemovedDirs) == 0
}

// UndoConflictError is a refusal: a top-level file has the name of a file in a
// role directory and different bytes.
type UndoConflictError struct {
	Root  string
	Files []string
}

func (e *UndoConflictError) Error() string {
	return fmt.Sprintf("%s already holds files at the top level whose names are also in hub/ or node/, with different contents: %s. "+
		"Nothing was moved. This is what an older binary leaves when it was started on the migrated layout and made new key material; "+
		"decide which copy is the one in use before anything else is done",
		e.Root, strings.Join(e.Files, ", "))
}

// UndoLayout moves a pki_dir root back to the flat layout older binaries read:
// every file in `<root>/hub` and `<root>/node` goes to `<root>`, and the two
// directories are removed when nothing is left in them. It is the reverse of
// OpenRole, and the one definition of how the two roles' files come back
// together, so a rollback does not depend on the order an operator typed `mv`
// in (DIVERGENCE 5.836.1: on a shared host the file moved last won, and a
// node's ca.crt over the hub's made the older hub see its CAs change).
//
// # The shared files
//
// ca.crt, ca-retired.crt and template-random.key have one copy per role after
// the migration and one place at the top level. The hub's copy wins when the
// hub is on this host, meaning `hub/ca.key` exists or a ca.key is already at
// the top level (so the rule does not change half way through a run that was
// interrupted); otherwise the node's does. The reason is that the top-level
// ca.crt of the old layout was the hub's bundle, which the hub compares with
// the CAs it issues from, while the node's copy is only a trust copy it
// rewrites from whatever a hub sends. A losing copy that is identical is
// removed, being a duplicate; one that differs is left in its role directory,
// which is then kept, and is reported.
//
// # What is refused
//
// A top-level file with a name that a role directory also has, and different
// bytes, stops everything before the first move; every such name is reported.
// Identical bytes are an interrupted earlier run and are finished.
//
// # What is not moved
//
// Dotfiles, subdirectories and anything that is not a regular file. They are
// reported in Left and their directory is kept: `mv hub/*` misses dotfiles
// too, and a directory that cannot be removed is better said than guessed at.
//
// Each file is one rename, which keeps its owner, mode and inode, so a crash
// between two leaves a state the next run plans from again.
func UndoLayout(root string, dryRun bool) (UndoReport, error) {
	plan, err := planUndo(root)
	if err != nil {
		return UndoReport{}, err
	}
	report := UndoReport{Steps: plan.steps, Left: plan.left}
	for _, role := range []Role{RoleHub, RoleNode} {
		if !plan.hasDir[role] {
			continue
		}
		dir := RoleFiles(root, role).Dir
		if plan.leftIn[role] {
			report.KeptDirs = append(report.KeptDirs, dir)
		} else {
			report.RemovedDirs = append(report.RemovedDirs, dir)
		}
	}
	if dryRun {
		return report, nil
	}
	for _, step := range plan.steps {
		from := RoleFiles(root, step.Role).Path(step.Name)
		if step.Kind == "moved" {
			err = atomicfile.Rename(from, filepath.Join(root, step.Name))
		} else {
			err = os.Remove(from)
		}
		if err != nil {
			return report, fmt.Errorf("undoing the layout, %s: %w", step, err)
		}
	}
	for _, dir := range report.RemovedDirs {
		if err := os.Remove(dir); err != nil {
			return report, fmt.Errorf("removing %s, which should be empty: %w", dir, err)
		}
	}
	return report, nil
}

type undoPlan struct {
	steps  []UndoStep
	left   []string
	hasDir map[Role]bool
	leftIn map[Role]bool
}

func planUndo(root string) (undoPlan, error) {
	plan := undoPlan{hasDir: map[Role]bool{}, leftIn: map[Role]bool{}}
	copies := map[Role]map[string]bool{RoleHub: {}, RoleNode: {}}
	for _, role := range []Role{RoleHub, RoleNode} {
		dir := RoleFiles(root, role).Dir
		entries, err := os.ReadDir(dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return plan, fmt.Errorf("reading %s: %w", dir, err)
		}
		plan.hasDir[role] = true
		for _, e := range entries {
			switch {
			case strings.HasPrefix(e.Name(), "."):
				plan.leave(role, e.Name(), "a dotfile, which this does not move")
			case !e.Type().IsRegular():
				plan.leave(role, e.Name(), "not a regular file")
			default:
				copies[role][e.Name()] = true
			}
		}
	}
	top := map[string]bool{}
	if entries, err := os.ReadDir(root); err == nil {
		for _, e := range entries {
			if e.Type().IsRegular() {
				top[e.Name()] = true
			}
		}
	}

	hubIsHere := copies[RoleHub][CAKeyFile] || top[CAKeyFile]
	var conflicts []string
	for _, name := range undoNames(copies) {
		shared := whoOwns(name) == sharedByBoth
		order := []Role{RoleHub, RoleNode}
		if shared && !hubIsHere {
			order = []Role{RoleNode, RoleHub}
		}
		conflicts = append(conflicts, plan.place(root, name, order, shared, copies, top[name])...)
	}
	if len(conflicts) > 0 {
		sort.Strings(conflicts)
		return plan, &UndoConflictError{Root: root, Files: conflicts}
	}
	sort.Strings(plan.left)
	return plan, nil
}

func (p *undoPlan) leave(role Role, name, why string) {
	p.leftIn[role] = true
	p.left = append(p.left, fmt.Sprintf("%s/%s: %s", role, name, why))
}

// place plans one name. The first role in order is the winner of a shared
// name. A shared copy that is not the winner's is never a reason to refuse:
// the two differ whenever either role has been renewed, so it is removed if
// identical and otherwise left, not compared as a conflict.
func (p *undoPlan) place(root, name string, order []Role, shared bool, copies map[Role]map[string]bool, topHolds bool) (conflicts []string) {
	var target string
	if topHolds {
		target = filepath.Join(root, name)
	}
	for _, role := range order {
		if !copies[role][name] {
			continue
		}
		path := RoleFiles(root, role).Path(name)
		switch {
		case target == "":
			p.steps = append(p.steps, UndoStep{Kind: "moved", Role: role, Name: name})
			target = path
		case sameBytes(target, path):
			p.steps = append(p.steps, UndoStep{Kind: "removed duplicate", Role: role, Name: name})
		case shared && role != order[0]:
			p.leave(role, name, "differs from the "+name+" at the top level, which is the other role's; kept, not deleted")
		default:
			conflicts = append(conflicts, name)
		}
	}
	return conflicts
}

func undoNames(copies map[Role]map[string]bool) []string {
	seen := map[string]bool{}
	var out []string
	for _, set := range copies {
		for name := range set {
			if !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	sort.Strings(out)
	return out
}

// sameBytes is false for a file it cannot read, which makes an unreadable
// file a conflict or a kept copy rather than a deletion.
func sameBytes(a, b string) bool {
	left, err := atomicfile.Read(a)
	if err != nil {
		return false
	}
	right, err := atomicfile.Read(b)
	if err != nil {
		return false
	}
	return bytes.Equal(left, right)
}
