package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"time"

	"github.com/edlitmus/halite/internal/config"
	"github.com/edlitmus/halite/internal/job"
	"github.com/edlitmus/halite/internal/relay"
	"github.com/edlitmus/halite/internal/transport"
)

// A return the hub could not be given is written down and sent later. The
// job has run, and a hub that is restarting for longer than the retries
// last would otherwise never hear that it did. The spool is the relay's.

// respoolEvery is how often spooled returns are tried again without a new
// stream: a post can fail while the stream stays up.
const respoolEvery = 30 * time.Second

func (n *node) openReturnSpool() {
	dir := filepath.Join(n.cfg.String("state_dir", config.DefaultStateDir), "return-spool")
	spool, err := relay.OpenSpool(dir, 0)
	if err != nil {
		// Not fatal: a node that will not start is one no job can repair.
		n.log.Warn("returns the hub cannot take will be lost: no return spool",
			"dir", dir, "error", err.Error())
		return
	}
	n.returnSpool = spool
}

// keepReturn writes ret to the spool, and reports whether it did.
func (n *node) keepReturn(ret *job.Return) bool {
	if n.returnSpool == nil {
		return false
	}
	body, err := transport.EncodeBody(ret)
	if err == nil {
		err = n.returnSpool.Put(body, time.Now())
	}
	if err != nil {
		n.log.Error("could not keep a return for later", "jid", string(ret.JID), "error", err.Error())
		return false
	}
	n.log.Warn("kept a return to send when the hub can take it", "jid", string(ret.JID))
	return true
}

// sendSpooled posts what the spool holds, oldest first, and stops at the
// first failure that may succeed later.
func (n *node) sendSpooled(ctx context.Context, client returnPoster) {
	if n.returnSpool == nil {
		return
	}
	for ctx.Err() == nil {
		entry, ok, err := n.returnSpool.Next()
		if err != nil {
			n.log.Warn("could not read the return spool", "error", err.Error())
			return
		}
		if !ok {
			return
		}
		// An entry cut short by a crash can never be sent, and left in
		// place would hold back every one behind it.
		if json.Valid(entry.Body) {
			err = client.Return(ctx, json.RawMessage(entry.Body))
			switch {
			case err == nil:
				n.log.Info("sent a return that was kept", "entry", entry.Name)
			case transport.Permanent(err):
				n.log.Warn("the hub refused a kept return", "entry", entry.Name, "error", err.Error())
			default:
				return
			}
		} else {
			n.log.Warn("discarding an unreadable kept return", "entry", entry.Name)
		}
		if err := n.returnSpool.Remove(entry); err != nil {
			n.log.Warn("could not remove a kept return", "entry", entry.Name, "error", err.Error())
			return
		}
	}
}
