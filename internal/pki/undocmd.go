package pki

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
)

// UndoUsage is the help both binaries print for their undo-pki-layout command,
// so the two cannot describe it differently.
const UndoUsage = `undo-pki-layout flags:
  --pki-dir <dir>      root of the key material, default from pki_dir;
                       files in <dir>/hub and <dir>/node move back to <dir>
  --dry-run            say each move that would be made and change nothing

undo-pki-layout moves a key directory back to the flat layout that binaries
older than the per-role pki_dir layout (DIVERGENCE 5.836) read. Use it when
rolling back to such a binary, after the hub and the node have stopped. It
never overwrites: a top-level file with a different content than the one in
hub/ or node/ stops it with nothing moved. On a host that runs both roles it
handles both, and the hub's ca.crt is the one left at the top level.
`

// UndoCommand is the body of `undo-pki-layout`, shared by halostat-hub and
// halostat-node so that the page that quotes its output quotes one thing. It
// returns the exit status.
func UndoCommand(stdout, stderr io.Writer, root string, dryRun bool) int {
	report, err := UndoLayout(root, dryRun)
	var conflict *UndoConflictError
	switch {
	case errors.As(err, &conflict):
		fmt.Fprintf(stderr, "halostat: %v\n", err)
		fmt.Fprintln(stderr, "Do not delete anything yet. The older hub may have made a new CA here; see \"If the older hub already started\" in docs/upgrading-from-0.2.0.md.")
		return 1
	case err != nil:
		fmt.Fprintf(stderr, "halostat: %v\n", err)
		return 1
	}
	if report.Nothing() {
		fmt.Fprintf(stdout, "%s is already in the flat layout; nothing to do.\n", root)
		return 0
	}
	fmt.Fprintln(stdout, "Stop halostat-hub and halostat-node before using the older binaries; this command does not check whether they are running.")
	verb := ""
	if dryRun {
		verb = "would have "
		fmt.Fprintln(stdout, "Dry run: nothing is changed.")
	}
	for _, step := range report.Steps {
		if dryRun {
			fmt.Fprintln(stdout, step.Planned())
		} else {
			fmt.Fprintln(stdout, step)
		}
	}
	for _, dir := range report.RemovedDirs {
		fmt.Fprintf(stdout, "%sremoved the empty directory %s/\n", verb, filepath.Base(dir))
	}
	for _, left := range report.Left {
		fmt.Fprintf(stdout, "left in place: %s\n", left)
	}
	for _, dir := range report.KeptDirs {
		fmt.Fprintf(stdout, "kept %s/ because it still holds the files above. Older binaries do not read it, and the new ones will use what is in it again; remove it only once you have looked at them\n", filepath.Base(dir))
	}
	if dryRun {
		return 0
	}
	fmt.Fprintln(stdout, "Start the older hub, then the older node, and check:")
	fmt.Fprintln(stdout, "  - the hub log does not contain \"created a new enrollment CA\"")
	fmt.Fprintln(stdout, "  - halostat-hub keys fingerprint prints the fingerprint you wrote down before the upgrade")
	fmt.Fprintln(stdout, "  - the node log does not contain \"refused the CA bundle\"")
	return 0
}
