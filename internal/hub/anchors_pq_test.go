package hub

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/nodeevidence"
	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/transport"
)

// **A hub holding the ML-DSA-87 CA signs every receipt with both keys**
// (DIVERGENCE 5.805), and the receipt -- as answered and as filed --
// verifies under the rule a node holding both CAs applies, which needs
// both halves. A hub without one signs the P-384 half alone, which is
// TestAReportedHeadIsRecordedAndReceipted's case, held here by its shape.
//
// The lab's authority is pointed at its PKI directory, as `serve`'s is,
// because the ML-DSA CA reaches the receipt only through the CA set the
// authority reads from disk: a hub that made the CA and signed without
// it is the defect this would catch.
func TestAHubWithTheMLDSACASignsReceiptsWithBoth(t *testing.T) {
	var pq *pki.CA
	l := newLabWith(t, func(s *Server) {
		files := pki.Files{Dir: filepath.Dir(s.Authority.Store.Dir())}
		var err error
		if pq, _, err = files.EnsurePQCA("halostat enrollment CA (ML-DSA-87)", time.Hour); err != nil {
			t.Fatal(err)
		}
		s.Authority.CAFiles = &files
	})
	dir := l.withAnchors(t)
	node := l.enrolled(t, "web1.example")

	res, err := node.AnchorEvidence(context.Background(), transport.EvidenceAnchorRequest{
		Seq: 3, Hash: headA, Receipts: []string{transport.ReceiptMLDSA87},
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(strings.Fields(res.Signature)); n != 2 {
		t.Fatalf("the receipt has %d halves; a hub holding the ML-DSA-87 CA signs with both", n)
	}
	both := []*x509.Certificate{l.ca.Cert, pq.Cert}
	if err := nodeevidence.VerifyReceiptFrom(both, res.NodeID, res.Seq, res.Hash, res.Received, res.Signature); err != nil {
		t.Fatalf("the receipt does not verify against both CAs: %v", err)
	}
	// A node not yet sent the ML-DSA CA still takes it.
	if err := nodeevidence.VerifyReceipt(l.ca.Cert, res.NodeID, res.Seq, res.Hash, res.Received, res.Signature); err != nil {
		t.Fatalf("a hybrid receipt is refused by a node holding the P-384 CA alone: %v", err)
	}
	lines := anchorLines(t, dir, "web1.example")
	if len(lines) != 1 || lines[0].Receipt != res.Signature {
		t.Fatalf("the hub filed a different receipt from the one it answered: %+v", lines)
	}
	if _, err := nodeevidence.VerifyStoredReceiptFrom(both, true, res.NodeID, lines[0].Seq, lines[0].Hash, lines[0].Received, lines[0].Receipt); err != nil {
		t.Fatalf("the filed receipt does not verify with both halves required: %v", err)
	}
}

// **A node older than 5.805 is answered with the P-384 half alone**, by
// a hub that holds the ML-DSA CA: it does not list the half in its
// report, and would refuse a receipt that had one -- it base64-decodes
// the whole signature -- and so file nothing at all.
func TestAHubSignsThePQHalfOnlyForANodeThatReadsIt(t *testing.T) {
	l := newLabWith(t, func(s *Server) {
		files := pki.Files{Dir: filepath.Dir(s.Authority.Store.Dir())}
		if _, _, err := files.EnsurePQCA("halostat enrollment CA (ML-DSA-87)", time.Hour); err != nil {
			t.Fatal(err)
		}
		s.Authority.CAFiles = &files
	})
	l.withAnchors(t)
	node := l.enrolled(t, "web1.example")
	res, err := node.AnchorEvidence(context.Background(), transport.EvidenceAnchorRequest{Seq: 3, Hash: headA})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(strings.Fields(res.Signature)); n != 1 {
		t.Fatalf("a node that did not list ml-dsa-87 was given a receipt of %d halves", n)
	}
	if _, err := base64.StdEncoding.DecodeString(res.Signature); err != nil {
		t.Fatalf("the receipt is not one base64 value, which is all a node before 5.805 reads: %v", err)
	}
}

func TestAHubWithoutTheMLDSACASignsTheP384HalfAlone(t *testing.T) {
	l := newLab(t)
	l.withAnchors(t)
	node := l.enrolled(t, "web1.example")
	res, err := node.AnchorEvidence(context.Background(), transport.EvidenceAnchorRequest{
		Seq: 3, Hash: headA, Receipts: []string{transport.ReceiptMLDSA87},
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(strings.Fields(res.Signature)); n != 1 {
		t.Fatalf("a hub holding no ML-DSA-87 CA gave a receipt of %d halves", n)
	}
}
