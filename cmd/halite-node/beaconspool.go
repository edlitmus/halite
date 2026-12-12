package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"github.com/edlitmus/halite/internal/config"
	"github.com/edlitmus/halite/internal/relay"
	"github.com/edlitmus/halite/internal/transport"
	"github.com/edlitmus/halite/internal/value"
)

// A beacon event the hub could not be given is written down and sent
// later, as a return is (returnspool.go). The engine used to log "a beacon
// event could not be sent" and forget it, so a service that went down
// while the hub was restarting was never reported: the beacon had already
// remembered what it said (on_change_only), and it would not say it again.
// DIVERGENCE 5.825.
//
// The spool is the relay's, and so is its bound: a full spool refuses a
// new event rather than discarding the oldest.

// beaconSpoolEvery is how often kept events are tried again when no new
// event has come along to do it.
const beaconSpoolEvery = 30 * time.Second

// keptEvent is what a spool file holds. The payload is encoded by the
// value package, as hubEvents.Send does, so that a 64-bit integer in it
// goes back out as the integer it came in as.
type keptEvent struct {
	Tag  string          `json:"tag"`
	Data json.RawMessage `json:"data,omitempty"`
}

func (n *node) openBeaconSpool() {
	dir := filepath.Join(n.cfg.String("state_dir", config.DefaultStateDir), "beacon-spool")
	spool, err := relay.OpenSpool(dir, 0)
	if err != nil {
		// Not fatal: a node that will not start is one no beacon can repair.
		n.log.Warn("beacon events the hub cannot take will be lost: no beacon spool",
			"dir", dir, "error", err.Error())
		return
	}
	n.beaconSpool = &beaconSpool{files: spool}
}

// beaconSpool is the spool and the lock that keeps a drain and a new event
// from sending the same file twice.
type beaconSpool struct {
	mu    sync.Mutex
	files *relay.Spool
}

// sendBeaconEvent is what the beacon engine sends through: the event goes
// to the hub, and failing that, to disk.
//
// Anything already kept goes first, so that events reach the hub in the
// order they were seen rather than the newest ahead of the backlog. It
// answers nil for an event it has kept, because from the engine's side
// the event is no longer its to deal with.
func (n *node) sendBeaconEvent(tag string, data map[string]any) error {
	if n.beaconSpool == nil {
		return n.sendEvent(tag, data)
	}
	n.beaconSpool.mu.Lock()
	defer n.beaconSpool.mu.Unlock()

	if n.beaconSpool.files.Count() > 0 {
		n.sendKeptEvents(context.Background())
		if n.beaconSpool.files.Count() > 0 {
			return n.keepEvent(tag, data)
		}
	}
	err := n.sendEvent(tag, data)
	if err == nil || transport.Permanent(err) {
		return err
	}
	n.log.Warn("could not send a beacon event; keeping it", "tag", tag, "error", err.Error())
	return n.keepEvent(tag, data)
}

// keepEvent writes an event to the spool, and says so if it could not.
func (n *node) keepEvent(tag string, data map[string]any) error {
	if n.beaconSpool == nil {
		return fmt.Errorf("no beacon spool to keep %s in", tag)
	}
	var encoded json.RawMessage
	if len(data) > 0 {
		raw, err := value.EncodeJSON(data, 0)
		if err != nil {
			return fmt.Errorf("the event payload will not encode: %w", err)
		}
		encoded = raw
	}
	body, err := json.Marshal(keptEvent{Tag: tag, Data: encoded})
	if err == nil {
		err = n.beaconSpool.files.Put(body, time.Now())
	}
	if err != nil {
		return fmt.Errorf("could not keep %s for later: %w", tag, err)
	}
	return nil
}

// sendKeptEvents sends what the spool holds, oldest first, and stops at
// the first failure that may succeed later. The caller holds
// beaconSpool.mu.
func (n *node) sendKeptEvents(ctx context.Context) {
	for ctx.Err() == nil {
		entry, ok, err := n.beaconSpool.files.Next()
		if err != nil {
			n.log.Warn("could not read the beacon spool", "error", err.Error())
			return
		}
		if !ok {
			return
		}
		var kept keptEvent
		data, err := decodeKeptEvent(entry.Body, &kept)
		switch {
		case err != nil:
			// An entry cut short by a crash can never be sent, and left
			// in place would hold back every one behind it.
			n.log.Warn("discarding an unreadable kept beacon event", "entry", entry.Name, "error", err.Error())
		default:
			err = n.sendEvent(kept.Tag, data)
			switch {
			case err == nil:
				n.log.Info("sent a beacon event that was kept", "entry", entry.Name, "tag", kept.Tag)
			case transport.Permanent(err):
				n.log.Warn("the hub refused a kept beacon event",
					"entry", entry.Name, "tag", kept.Tag, "error", err.Error())
			default:
				return
			}
		}
		if err := n.beaconSpool.files.Remove(entry); err != nil {
			n.log.Warn("could not remove a kept beacon event", "entry", entry.Name, "error", err.Error())
			return
		}
	}
}

func decodeKeptEvent(body []byte, kept *keptEvent) (map[string]any, error) {
	if err := json.Unmarshal(body, kept); err != nil {
		return nil, err
	}
	if kept.Tag == "" {
		return nil, fmt.Errorf("no tag")
	}
	if len(kept.Data) == 0 {
		return nil, nil
	}
	// UseNumber, because float64 is the one place a 64-bit integer in an
	// event would lose its low digits.
	dec := json.NewDecoder(bytes.NewReader(kept.Data))
	dec.UseNumber()
	var data map[string]any
	if err := dec.Decode(&data); err != nil {
		return nil, err
	}
	return data, nil
}

// drainBeaconSpool retries what is kept while no new event has come to do
// it, for as long as the node runs.
func (n *node) drainBeaconSpool(ctx context.Context) {
	if n.beaconSpool == nil {
		return
	}
	again := time.NewTicker(beaconSpoolEvery)
	defer again.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-again.C:
			n.beaconSpool.mu.Lock()
			if n.beaconSpool.files.Count() > 0 {
				n.sendKeptEvents(ctx)
			}
			n.beaconSpool.mu.Unlock()
		}
	}
}
