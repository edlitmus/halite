package builtin

import (
	"testing"

	"github.com/halostat/halostat/internal/dbus"
)

// Only a JobRemoved that systemd's own connection sent is believed. Any
// local account could send one to the agent's bus name, naming the job
// with the result it liked (finding 128 of the 2026-12-10 audit,
// DIVERGENCE 5.963).
func TestAJobRemovedFromAnotherSenderIsNotBelieved(t *testing.T) {
	const owner = ":1.1"
	signal := func(sender string) *dbus.Message {
		return &dbus.Message{Type: dbus.TypeSignal, Sender: sender, Interface: sdManager, Member: "JobRemoved"}
	}
	if !fromSystemd(signal(owner), owner) {
		t.Error("systemd's own JobRemoved was refused")
	}
	if fromSystemd(signal(":1.4242"), owner) {
		t.Error("a JobRemoved from another connection was believed")
	}
	forged := signal(owner)
	forged.Interface = "org.example.Fake"
	if fromSystemd(forged, owner) {
		t.Error("a signal on another interface was believed")
	}
}
