package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"path/filepath"
	"time"

	"github.com/halostat/halostat/internal/pki"
	"github.com/halostat/halostat/internal/transport"
)

// Waiting for the hub to admit the fleet before a first job is sent.
//
// A multi-driver run's `submit` cannot see the drivers, so the lab kits
// decided when to send it from the hub host's sockets: as soon as N were
// ESTABLISHED, submit. A socket is ESTABLISHED once TCP's handshake is
// done -- before TLS, before the hub has checked the certificate and
// revocation, and before it has attached the node to the fleet. So "wait
// for N established, then submit" times the job against admission still
// under way, and one phase's first ping took 27.4 s that way where the
// same build's other phases took 3.4-3.7 s (DIVERGENCE 5.770.1). The
// FreeBSD first-job figures since were taken the same way, one kit with a
// fixed delay added, which makes the error less likely and not absent
// (5.770.2).
//
// The hub's own count is halostat_hub_nodes_connected: Fleet.ConnectedCount,
// nodes with a live subscribe stream plus relayed nodes whose relay has
// one. A node is in it from the moment the hub answers the subscribe,
// which is the moment `run`'s own count uses (SubscribeOpened), so the
// single-process and multi-driver paths now wait for the same thing.
//
// It is read through the operator's /v1/metrics, which is not free: a
// scrape also lists the key store for four other gauges, copying every
// node's record under the store's lock each time. So the wait polls
// every -every (2 s by default) rather than continuously, records how
// many scrapes it made and the slowest, and stops before the submit, so
// nothing it does overlaps the job being timed. The price is up to one
// interval between the last admission and the submit, which a first job
// timed from its own submit does not see, but a job meant to land during
// the node writes (5.797.5) does: say so when comparing with runs that
// submitted on the socket count.

// connectedMetric is the gauge the wait reads. The test against a real
// hub fails if the hub stops exporting it under this name: a renamed
// gauge would otherwise read as zero and look like a fleet that never
// connected.
const connectedMetric = "halostat_hub_nodes_connected"

// admission is what a wait saw, written into the submit's file so that a
// result says what its first job was timed against.
type admission struct {
	Want int `json:"want"`
	// Seen is the last count read before the wait ended: at least Want
	// when Met, and the shortfall when the wait ran out.
	Seen          int     `json:"seen"`
	Met           bool    `json:"met"`
	WaitSeconds   float64 `json:"wait_seconds"`
	Scrapes       int     `json:"scrapes"`
	SlowestScrape float64 `json:"slowest_scrape_seconds"`
}

func (a admission) String() string {
	if a.Met {
		return fmt.Sprintf("the hub had admitted %d of %d after %s (%d scrape(s), slowest %s)",
			a.Seen, a.Want, secs(a.WaitSeconds), a.Scrapes, secs(a.SlowestScrape))
	}
	return fmt.Sprintf("NOT ALL ADMITTED: the hub had %d of %d after %s (%d scrape(s), slowest %s)",
		a.Seen, a.Want, secs(a.WaitSeconds), a.Scrapes, secs(a.SlowestScrape))
}

// waitAdmitted reads the hub's count every interval until it is at least
// want or timeout has passed. A scrape that fails is counted and retried
// rather than ending the wait: a hub restarting under the kit refuses
// for a while, and that is exactly when a kit starts waiting. It returns
// an error only when ctx ends.
func waitAdmitted(ctx context.Context, read func(context.Context) (int, error), want int, every, timeout time.Duration) (admission, error) {
	a := admission{Want: want}
	start := time.Now()
	deadline := start.Add(timeout)
	var lastErr error
	for {
		t := time.Now()
		n, err := read(ctx)
		a.Scrapes++
		a.SlowestScrape = max(a.SlowestScrape, time.Since(t).Seconds())
		if err == nil {
			a.Seen, lastErr = n, nil
		} else {
			lastErr = err
		}
		a.WaitSeconds = time.Since(start).Seconds()
		if err == nil && n >= want {
			a.Met = true
			return a, nil
		}
		if !time.Now().Add(every).Before(deadline) {
			if lastErr != nil && a.Seen == 0 {
				// Never one good read: say why, rather than "0 of N".
				return a, fmt.Errorf("reading %s: %w", connectedMetric, lastErr)
			}
			return a, nil
		}
		select {
		case <-ctx.Done():
			return a, ctx.Err()
		case <-time.After(every):
		}
	}
}

// connectedReader reads the count through an operator's client.
func connectedReader(op *transport.Client) func(context.Context) (int, error) {
	return func(ctx context.Context) (int, error) {
		m, err := scrape(ctx, op)
		if err != nil {
			return 0, err
		}
		v, ok := m[connectedMetric]
		if !ok {
			return 0, fmt.Errorf("the hub exports no %s", connectedMetric)
		}
		return int(v), nil
	}
}

// admitFlags are the wait's flags, shared by `wait` and `submit`.
type admitFlags struct {
	every, timeout *time.Duration
}

func addAdmitFlags(fs *flag.FlagSet) admitFlags {
	return admitFlags{
		every:   fs.Duration("admit-every", 2*time.Second, "how often to read the hub's admitted count while waiting"),
		timeout: fs.Duration("admit-timeout", 10*time.Minute, "how long to wait for the count"),
	}
}

func (f admitFlags) check() error {
	if *f.every <= 0 || *f.timeout <= 0 {
		return errors.New("-admit-every and -admit-timeout must be positive")
	}
	return nil
}

// waitCmd is the wait on its own, for a kit whose first job is not sent
// by `simfleet submit` (gwait.sh sends a grain target with hubctl). It
// exits 1 when the count is not reached, so a kit can stop instead of
// timing a job against a fleet that is not all there.
func waitCmd(args []string) error {
	fs := flag.NewFlagSet("wait", flag.ExitOnError)
	root := fs.String("root", "", "the directory `simfleet setup` wrote")
	hub := fs.String("hub", "127.0.0.1:4510", "the hub's address")
	serverName := fs.String("server-name", "localhost", "the name to verify in the hub's certificate")
	n := fs.Int("n", 0, "how many nodes the hub must have admitted")
	af := addAdmitFlags(fs)
	_ = fs.Parse(args)
	if *root == "" || *n <= 0 {
		return errors.New("-root and a positive -n are required")
	}
	if err := af.check(); err != nil {
		return err
	}
	ca, err := pki.RoleFiles(filepath.Join(*root, "pki"), pki.RoleHub).ReadCert(pki.CACertFile)
	if err != nil {
		return err
	}
	op, err := operatorClient(*root, *hub, *serverName, ca)
	if err != nil {
		return err
	}
	a, err := waitAdmitted(context.Background(), connectedReader(op), *n, *af.every, *af.timeout)
	if err != nil {
		return err
	}
	fmt.Println(a)
	if !a.Met {
		return errors.New("the wait ran out")
	}
	return nil
}
