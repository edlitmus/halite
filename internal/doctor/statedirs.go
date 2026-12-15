package doctor

import (
	"context"
	"fmt"
	"strings"
)

// StateDirState is what a node knows about the directories it keeps its
// own state and cache in, gathered by the node and judged here.
// DIVERGENCE 5.853.
type StateDirState struct {
	// Dirs are the node's state_dir and cache_dir, as it reads them.
	Dirs []string
	// Problems says, for each of those that exists, why an account
	// other than root or the node's own could write it.
	Problems []string
	// Pending is the shared directory the node's state still sits in
	// and will move out of when the node next starts; empty when there
	// is nothing to move.
	Pending string
}

// StateDirectories warns when the node's state or cache directory can be
// written by another account, and when its state has not yet left the
// directory it used to share with the hub.
//
// A warning and not a failure: the node runs, and refusing to start
// over a mode bit would leave a host unmanaged by the one program that
// could correct the mode. But it is the warning that matters most on a
// host that runs a hub beside the node, because there the other account
// exists and is a service that listens on the network.
func StateDirectories(state StateDirState) Check {
	return Check{
		Name:  "state directories",
		Roles: []string{RoleNode},
		Run: func(context.Context) Result {
			res := Result{Name: "state directories"}
			switch {
			case len(state.Problems) > 0:
				res.Status = Warn
				res.Detail = strings.Join(state.Problems, "; ")
				res.Remedy = "Give each directory to root and take group and other write away " +
					"(chown root:0 and chmod 0700). The node runs as root and reads back what it " +
					"keeps there -- its pillar, the record of which signed jobs it has run -- so an " +
					"account that can write the directory can rewrite those."
			case state.Pending != "":
				res.Status = Warn
				res.Detail = fmt.Sprintf("this node's state is still in %s, which it shared with the hub", state.Pending)
				res.Remedy = "Restart the node: it moves its own entries into its own state directory" +
					" when it starts, and doctor does not move anything."
			default:
				res.Status = Pass
				res.Detail = "root's, and writable by nobody else: " + strings.Join(state.Dirs, ", ")
			}
			return res
		},
	}
}
