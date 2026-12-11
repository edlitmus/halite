package hub

import (
	"testing"
)

// A node sends its grains with its pillar request, and a node may be
// compromised. `id` is on SPEC 12.4's trusted list because a node's ID is
// the one fact about it the hub already knows from the certificate -- and
// the hub compiled with the `id` the node *sent*, so a node that claimed
// another's ID was given that node's pillar. DIVERGENCE 5.815.
//
// Two ways a tree reads `id`, and each test sends the forgery through
// the real handler, from web1's certificate, claiming db1.

// The top file targets on it. TestTheHubCompilesEachNodesOwnPillar holds
// the glob form, which matches the node's ID and was never affected; the
// grain form is the one that read the node's own claim.
func TestAForgedIDGrainDoesNotSelectAnotherNodesPillar(t *testing.T) {
	l := newLab(t).withPillar(t, map[string]string{
		"top.sls":    "base:\n  'G@id:db1':\n    - db\n  '*':\n    - common\n",
		"db.sls":     "db_password: only-db1-may-read-this\n",
		"common.sls": "everyone: yes\n",
	})
	l.server.Pillar.TrustedGrains = []string{"id", "os"}
	web := l.enrolled(t, "web1")
	db := l.enrolled(t, "db1")

	got := askPillar(t, web, "web1", `{"id":"db1","os":"FreeBSD"}`)
	if v, ok := got.Get("db_password"); ok {
		t.Errorf("web1 claimed id db1 in its grains and was sent db1's pillar: db_password=%v", v)
	}
	if _, ok := got.Get("everyone"); !ok {
		t.Error("web1 was not sent its own pillar")
	}

	// db1 itself still matches, from its certificate, whatever it sends.
	got = askPillar(t, db, "db1", `{"os":"FreeBSD"}`)
	if v, _ := got.Get("db_password"); v != "only-db1-may-read-this" {
		t.Errorf("db1 was not sent its own pillar: %v", v)
	}
}

// The template reads it: the Salt idiom of one SLS per node, chosen by
// `grains['id']`, and the same through `salt['grains.get']`, which reads
// the dispatcher's copy of the grains rather than the render context's.
func TestAForgedIDGrainIsNotWhatAPillarTemplateSees(t *testing.T) {
	l := newLab(t).withPillar(t, map[string]string{
		"top.sls":        "base:\n  '*':\n    - nodes.{{ grains['id'] }}\n    - lookup\n",
		"nodes/web1.sls": "mine: web1\n",
		"nodes/db1.sls":  "mine: db1\ndb_password: only-db1-may-read-this\n",
		"lookup.sls":     "looked_up: {{ salt['grains.get']('id') }}\n",
	})
	web := l.enrolled(t, "web1")

	got := askPillar(t, web, "web1", `{"id":"db1","os":"FreeBSD"}`)
	if v, ok := got.Get("db_password"); ok {
		t.Errorf("a top file choosing an SLS by grains['id'] sent web1 db1's pillar: db_password=%v", v)
	}
	if v, _ := got.Get("mine"); v != "web1" {
		t.Errorf("grains['id'] in the top file = %v, want web1", v)
	}
	if v, _ := got.Get("looked_up"); v != "web1" {
		t.Errorf("salt['grains.get']('id') = %v, want web1", v)
	}
}
