package main

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/job"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/transport"
)

// The evidence anchor reuses its connection to the hub, as returns do, and
// opens a new one only when what hubClient reads from disk has changed.
//
// runConnect hands startAnchoring a function that calls hubClient, and each
// call builds a new http.Transport: one TCP connection and one TLS
// handshake per report, which is one per job, never closed. On a FreeBSD
// host 2,000 real nodes behind one relay each spent about 15.7 ms of CPU a
// job, about 40% of it in client handshakes (DIVERGENCE 5.808.27). Counted
// at the hub's listener, through startAnchoring and a client built the way
// runConnect builds it.
func TestAnchorReportsShareOneConnectionUntilTheCertificateChanges(t *testing.T) {
	l := newAnchorLab(t, "web1.example")
	n := nodeForEvidence(t, "")
	args, err := cli.Parse([]string{"--hub", l.addr, "--pki-dir", l.pkiDir})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n.startAnchoring(ctx, func() *transport.Client {
		c, _ := n.hubClient(args)
		return c
	})

	// Each report is waited for before the next job's result is recorded,
	// so that none is coalesced into another: what is counted is reports.
	reports := 0
	report := func(count int) {
		t.Helper()
		for range count {
			reports++
			n.recordJobResult(&job.Return{JID: job.ID(fmt.Sprintf("20261229T0000000000%02d", reports)),
				NodeID: "web1.example", Fun: "test.ping", Success: true, Schema: job.ReturnSchema})
			waitFor(t, "the receipt for the report", func() bool {
				return len(receiptsIn(records(t, n))) == reports
			})
		}
	}

	report(10)
	if got := l.accepted.Load(); got != 1 {
		t.Fatalf("10 anchor reports opened %d connections to the hub, want 1", got)
	}

	renewNodeCertificate(t, l)
	report(3)
	if got := l.accepted.Load(); got != 2 {
		t.Fatalf("after a renewal, %d connections in all, want 2: one for the old certificate and one for the new", got)
	}
}

// renewNodeCertificate issues a new certificate for the node's own key and
// writes it where the node reads it.
func renewNodeCertificate(t *testing.T, l *anchorLab) {
	t.Helper()
	files := pki.RoleFiles(l.pkiDir, pki.RoleNode)
	key, err := files.ReadKey(pki.NodeKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := pki.NewNodeCSR(key, l.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.DecodeCSR(pki.EncodeCSR(csrDER))
	if err != nil {
		t.Fatal(err)
	}
	der, err := l.ca.IssueNode(csr, l.nodeID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := files.WriteCert(pki.NodeCertFile, der); err != nil {
		t.Fatal(err)
	}
}
