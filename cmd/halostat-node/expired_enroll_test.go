package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Audit finding 50, with the real binaries. A node's certificate lapses;
// what is left is its key, which is what somebody has who took the key
// from a decommissioned host, a disk image or a backup. With node.crt moved
// aside, `halostat-node enroll` sends a request signed by that key and no
// certificate. The hub used to issue to it at once, in manual mode, and
// no operator saw it. It now waits for `keys accept`, and the node
// collects once that has run. DIVERGENCE 5.865.
func TestAnExpiredNodesKeyAloneWaitsForAnOperator(t *testing.T) {
	lab := newRevokeLab(t, "lapsed1")
	hubYAML := filepath.Join(lab.dir, "hub", "hub.yaml")
	cfg, err := os.ReadFile(hubYAML)
	if err != nil {
		t.Fatal(err)
	}
	// The lifetime is the hub's own certificate's too, and the hub checks
	// that on a longer interval than this, so the hub is started again
	// once the node's has lapsed: it issues itself a new one at start.
	lab.write("hub/hub.yaml", string(cfg)+"certificate_lifetime: 20s\n")
	stopHub := lab.startHub()
	lab.enroll()

	var certs []string
	_ = filepath.WalkDir(filepath.Join(lab.dir, "node"), func(p string, d os.DirEntry, err error) error {
		if err == nil && d.Name() == "node.crt" {
			certs = append(certs, p)
		}
		return nil
	})
	if len(certs) != 1 {
		t.Fatalf("expected one node.crt, found %v", certs)
	}
	time.Sleep(21 * time.Second)
	stopHub()
	lab.startHub()
	if err := os.Rename(certs[0], certs[0]+".lapsed"); err != nil {
		t.Fatal(err)
	}

	again := &syncBuffer{}
	flags := append([]string{"enroll", "--hub-fingerprint", lab.hubFingerprint()}, lab.nodeArgs...)
	code := waitExit(t, lab.start(again, lab.nodeBin, flags...), 30*time.Second, again)
	if _, err := os.Stat(certs[0]); err == nil {
		t.Errorf("the key alone was issued a certificate, with no operator (exit %d):\n%s", code, again.String())
	}
	if code != 2 || !strings.Contains(again.String(), "waiting for an operator") {
		t.Errorf("enroll with the lapsed node's key exited %d, want 2 and pending:\n%s", code, again.String())
	}

	// The operator's decision brings it back, from the request it sent.
	lab.hubCommand("keys", "accept", "lapsed1")
	collect := &syncBuffer{}
	if code := waitExit(t, lab.start(collect, lab.nodeBin, flags...), 30*time.Second, collect); code != 0 {
		t.Fatalf("collecting after the operator accepted exited %d:\n%s", code, collect.String())
	}
	if _, err := os.Stat(certs[0]); err != nil {
		t.Errorf("no certificate after the operator accepted: %v\n%s", err, collect.String())
	}
}
