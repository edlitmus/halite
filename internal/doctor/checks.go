package doctor

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// The checks SPEC 26.4 names, other than the FIPS one, which has enough
// to say for itself to live in fips.go.
//
// Every one of them takes its inputs rather than reaching for them. A
// diagnostic that can only be exercised on a broken node is one nobody
// can be sure of, and the whole point of these is to be trusted at the
// moment somebody is already having a bad day.

// Running is what this command knows about the configuration the
// long-running service started with.
//
// `doctor` is a process of its own. Before DIVERGENCE 5.589 every caller
// said the file matched "what this process is running" -- the node by
// comparing two loads of the file inside the doctor's own process, the hub
// and the API by passing true -- and the process running was the doctor.
// A service started on last month's file passed. So the comparison is now
// stated or it is not made: Known says whether there was anything to
// compare with, and Basis says what it was, or why there was nothing.
type Running struct {
	// Known is true when Same means something.
	Known bool
	// Same is whether the file's digest is the one the service recorded.
	Same bool
	// Basis is shown to the operator. With Known it names what the file
	// was compared with ("the configuration record the agent wrote when it
	// started, at …"); without, it says why no comparison was made.
	Basis string
}

// ConfigValidity reports whether the configuration this process is
// running with loaded cleanly.
//
// `loadErr` is what re-reading the configuration from disk gave. It is
// re-read rather than reported from memory on purpose: the interesting
// case is a file edited since the service started, where the running
// process is fine and the next restart is not. That is a failure an
// operator finds at the worst possible moment otherwise.
func ConfigValidity(path string, loadErr error, unknownKeys []string, running Running) Check {
	return Check{
		Name:  "configuration validity",
		Roles: []string{RoleNode, RoleHub, RoleAPI},
		Run: func(context.Context) Result {
			res := Result{Name: "configuration validity"}
			if loadErr != nil {
				res.Status = Fail
				res.Detail = fmt.Sprintf("%s does not load: %v", path, loadErr)
				res.Remedy = "This process is running on what it read at startup; the next " +
					"restart will not start.\nFix the file, then run this again before restarting."
				return res
			}
			if len(unknownKeys) > 0 {
				sort.Strings(unknownKeys)
				res.Status = Warn
				res.Detail = fmt.Sprintf("%s loads, with %d setting(s) this build does not read: %s",
					path, len(unknownKeys), strings.Join(unknownKeys, ", "))
				res.Remedy = "A setting nothing reads is a setting that is not doing what it " +
					"looks like it is doing.\nCheck the spelling against `halostat-node config` " +
					"or remove it."
				return res
			}
			if running.Known && !running.Same {
				res.Status = Warn
				res.Detail = fmt.Sprintf("%s loads but differs from %s", path, running.Basis)
				res.Remedy = "The file has been edited since the service started. Restart to " +
					"pick it up, or revert the file."
				return res
			}
			res.Status = Pass
			if running.Known {
				res.Detail = fmt.Sprintf("%s loads, and matches %s", path, running.Basis)
				return res
			}
			// Pass, because the question this check exists for -- will
			// the next restart start? -- has been answered. The second
			// question has not, and the detail says so rather than
			// leaving the reader to assume it was asked.
			res.Detail = fmt.Sprintf("%s loads; not compared with what the service is running: %s",
				path, running.Basis)
			return res
		},
	}
}

// CertificateKind is what a certificate is for, which decides who renews
// it and so what the remedy for it says.
//
// The remedy used to be one sentence for every certificate -- `halostat-node
// renew` on a node, `keys operator create` for an operator -- and the
// certificate a lab API warned about was its serving pair, which neither
// command touches (issue 813, DIVERGENCE 5.711). The label cannot carry
// this: it is prose for the reader, and three programs spell their labels
// three ways.
type CertificateKind int

const (
	// UnclassifiedCertificate is the zero value, so a caller that forgets
	// to say what a certificate is gets a remedy that says so rather than
	// one written for some other certificate.
	UnclassifiedCertificate CertificateKind = iota
	// NodeCertificate is node.crt, which the node renews itself.
	NodeCertificate
	// HubCertificate is hub.crt, which the hub renews itself.
	HubCertificate
	// OperatorCertificate is an operator-<name>.crt in the hub's key
	// directory, which nothing renews.
	OperatorCertificate
	// APIOperatorCertificate is the operator certificate halostat-api
	// presents to the hub: an operator certificate, with the API's own
	// behaviour on a reissue.
	APIOperatorCertificate
	// APIServingCertificate is halostat-api's `tls_cert`, from the site's
	// HTTPS PKI. No halostat command issues it.
	APIServingCertificate
	// EnrollmentCA is ca.crt, wherever it is held, rotated by `keys rotate-ca`.
	EnrollmentCA
)

// CertificateKinds is every kind, in the order their remedies are given.
func CertificateKinds() []CertificateKind {
	return []CertificateKind{
		UnclassifiedCertificate, NodeCertificate, HubCertificate, OperatorCertificate,
		APIOperatorCertificate, APIServingCertificate, EnrollmentCA,
	}
}

// CertificateRemedy is what renews or replaces a certificate of this kind.
//
// Each sentence is held by two tests: one that it names the command that
// does it (TestEachCertificateKindHasItsOwnRemedy), and one that every
// command it names is in that program's dispatch
// (internal/docsaudit TestEveryCommandACertificateRemedyNamesExists).
// The claims beside the commands are the code's, and say where:
//
//   - a node renews at half its life while `connect` runs, presenting its
//     current certificate (cmd/halostat-node renewal.go), so one already
//     expired is re-enrolled instead: handbook chapter 37's table;
//   - the hub renews hub.crt at half its life while it runs and at start,
//     and issues another at start when it has expired (keepServingRenewed
//     and servingCertificate in cmd/halostat-hub serve.go), and logs a
//     failed renewal with the sentence quoted below;
//   - the API reads its operator pair before each request to the hub
//     (hubClient, 5.271) and its serving pair on a new connection, at
//     most every few seconds (internal/certreload, 5.250), so neither
//     needs a restart;
//   - the CA is rotated by `halostat-hub keys rotate-ca` with begin, switch
//     and finish phases, and ca.crt holds both CAs between begin and
//     finish (docs/operations.md, "Rotating the enrollment CA").
func CertificateRemedy(kind CertificateKind) string {
	switch kind {
	case NodeCertificate:
		return "This node's certificate: a running `halostat-node connect` renews it at half " +
			"its life; on a node that does not run it, `halostat-node renew`. Renewal presents " +
			"the current certificate, so one that has expired is replaced instead: " +
			"`halostat-hub keys revoke` and `halostat-hub keys delete` it on the hub, then " +
			"`halostat-node enroll --force`. A certificate that expires while the node is " +
			"connected keeps that connection and is refused on the next one, so the symptom " +
			"appears at a restart rather than at the expiry."
	case HubCertificate:
		return "This hub's certificate: `halostat-hub serve` renews it once half its life has " +
			"passed, while it runs and at start. One past half its life means renewal has been " +
			"failing, and the hub's log says why (\"renewing the hub's certificate failed\"); " +
			"one that is not yet there is renewed when it is. A restart past that point issues " +
			"another from the enrollment CA under the same key, and no node changes."
	case OperatorCertificate:
		return "An operator certificate: nothing renews it. Reissue it in place with " +
			"`halostat-hub keys operator create <name>`, which keeps the same cert:CN=<name> " +
			"the policy binds and does not revoke the previous one."
	case APIOperatorCertificate:
		return "The operator certificate this service presents to the hub: nothing renews " +
			"it. Reissue it on the hub with `halostat-hub keys operator create <name>`, into the " +
			"files this service reads; it reads them again before each request to the hub, " +
			"so it needs no restart."
	case APIServingCertificate:
		return "The certificate this service presents: no halostat command issues it. Renew it " +
			"from the CA that issued it (the site's HTTPS PKI, ACME, or a state) and replace " +
			"`tls_cert` and `tls_key` in place; this service reads them again on a new " +
			"connection, so it needs no restart."
	case EnrollmentCA:
		return "The enrollment CA: rotate it with `halostat-hub keys rotate-ca`, run on the hub " +
			"while it serves and without any node enrolling again: `begin` trusts a new CA " +
			"beside the old one, `switch` issues from the new one once `status` counts no " +
			"node unsent, and `finish` drops the old one once nothing holds a certificate " +
			"from it. During a rotation ca.crt holds both, and the earlier expiry is the one " +
			"that matters (operations guide, \"Rotating the enrollment CA\"). The ML-DSA-87 " +
			"CA is not moved by it; the operations guide says how that one is replaced."
	default:
		return "This program does not say who renews this certificate, which is a defect " +
			"in the program; handbook chapter 37 lists who renews each."
	}
}

// certificateRemedies is the remedy for each kind present, once each, in
// CertificateKinds order.
func certificateRemedies(kinds map[CertificateKind]bool) []string {
	var out []string
	for _, kind := range CertificateKinds() {
		if kinds[kind] {
			out = append(out, CertificateRemedy(kind))
		}
	}
	return out
}

// Expected is a certificate this process's configuration points at, and
// how much notice its rotation needs.
type Expected struct {
	// Kind is what the certificate is for, which decides the remedy.
	Kind CertificateKind
	// Cert is the certificate. Nil means the configuration names it and
	// the file is not there, which is reported rather than skipped:
	// absent and expired are different problems with different remedies,
	// and skipping the first quietly made them the same answer. See
	// DIVERGENCE 5.159.
	Cert *x509.Certificate
	// Absence is what a nil Cert means, and is required whenever one is
	// possible. A hub's own certificate missing is an outage and fails;
	// an operator the policy binds and nobody ever issued is a binding
	// that cannot be used, which is worth saying and is not an outage.
	// Empty is read as Fail, because a certificate that is named,
	// absent, and unclassified is more likely a gap than a plan.
	Absence Status
	// AbsentDetail replaces the sentence used when Cert is nil, for the
	// cases where "named here and not present" is not what happened.
	AbsentDetail string
	// Unreadable is why the file is there and could not be parsed. It
	// fails the check, with the reason and no dates. Callers used to
	// pass an empty certificate in its place, so the check reported a
	// zero NotAfter as "expired -9223372036854ms ago" -- a duration that
	// overflowed -- beside a label that already said it was unreadable.
	// DIVERGENCE 5.594.
	Unreadable error
	// WarnWithin is how long before expiry to begin saying so.
	//
	// Per certificate, because the certificates in one key directory do
	// not share a clock. An enrollment CA is issued for a decade and
	// rotating it re-enrols the estate; an operator credential is issued
	// for thirty days by default and reissued with one command. A single
	// window wide enough to be useful for the CA reports a
	// default-lifetime operator certificate as expiring on the day it
	// was created, which is a check that is permanently yellow and
	// therefore read by nobody.
	WarnWithin time.Duration
}

// CertificateExpiry checks every certificate this process depends on.
//
// Warns rather than fails on an approaching expiry, and the window is
// generous, because the point is to be told in time to act rather than
// on the morning it stops working. An expired one is a failure: nothing
// will connect. So is one the configuration names and the directory does
// not hold.
func CertificateExpiry(certs map[string]Expected, now time.Time) Check {
	return Check{
		Name:  "certificate validity and expiry",
		Roles: []string{RoleNode, RoleHub, RoleAPI},
		Run: func(context.Context) Result {
			res := Result{Name: "certificate validity and expiry"}
			if len(certs) == 0 {
				res.Status = Skip
				res.Detail = "this process holds no certificate"
				res.Remedy = "A node enrols with `halostat-node enroll`; a hub's own is created " +
					"when its CA is."
				return res
			}
			names := make([]string, 0, len(certs))
			for name := range certs {
				names = append(names, name)
			}
			sort.Strings(names)

			var absent, unissued, unreadable, expired, expiring, details []string
			// The kinds behind each finding, so the remedy is the one for
			// the certificates named rather than one for every certificate.
			failedKinds, expiringKinds := map[CertificateKind]bool{}, map[CertificateKind]bool{}
			for _, name := range names {
				want := certs[name]
				cert := want.Cert
				if want.Unreadable != nil {
					unreadable = append(unreadable, fmt.Sprintf("%s could not be read: %v",
						name, want.Unreadable))
					failedKinds[want.Kind] = true
					continue
				}
				// Named by the configuration and not on disk. Reported,
				// because the alternative is a check that passes for a
				// reason nobody can see.
				if cert == nil {
					detail := want.AbsentDetail
					if detail == "" {
						detail = name + " is named here and its file is not present"
					}
					if want.Absence == Warn {
						unissued = append(unissued, detail)
					} else {
						absent = append(absent, detail)
						failedKinds[want.Kind] = true
					}
					continue
				}
				left := cert.NotAfter.Sub(now)
				switch {
				case now.Before(cert.NotBefore):
					expired = append(expired, fmt.Sprintf("%s is not valid until %s",
						name, cert.NotBefore.UTC().Format(time.RFC3339)))
					failedKinds[want.Kind] = true
				case left <= 0:
					expired = append(expired, fmt.Sprintf("%s expired %s ago",
						name, roughly(-left)))
					failedKinds[want.Kind] = true
				case left <= want.WarnWithin:
					expiring = append(expiring, fmt.Sprintf("%s expires in %s", name, roughly(left)))
					expiringKinds[want.Kind] = true
				default:
					details = append(details, fmt.Sprintf("%s: %s left", name, roughly(left)))
				}
			}
			switch {
			case len(expired) > 0 || len(absent) > 0 || len(unreadable) > 0:
				res.Status = Fail
				failed := append(append(append([]string(nil), unreadable...), expired...), absent...)
				res.Detail = strings.Join(append(failed, expiring...), "; ")
				// The expiring ones are in the detail too, so their
				// remedies are here as well.
				for kind := range expiringKinds {
					failedKinds[kind] = true
				}
				res.Remedy = strings.Join(append(
					[]string{"Nothing will connect with an expired, missing or unreadable certificate."},
					certificateRemedies(failedKinds)...), "\n")
			case len(expiring) > 0 || len(unissued) > 0:
				res.Status = Warn
				res.Detail = strings.Join(append(append([]string(nil), expiring...), unissued...), "; ")
				// Two different problems, so two different remedies, and
				// only the ones that apply. Telling somebody to renew a
				// certificate that was never issued sends them looking
				// for a file that is not there.
				var remedy []string
				if len(expiring) > 0 {
					remedy = append(remedy, "Renew before it lapses.")
					remedy = append(remedy, certificateRemedies(expiringKinds)...)
				}
				if len(unissued) > 0 {
					remedy = append(remedy, "A binding with no certificate authorizes nobody: "+
						"issue it with `halostat-hub keys operator create <name>`, or take the "+
						"binding out of the policy. Nothing is broken until somebody expects "+
						"that principal to work.")
				}
				res.Remedy = strings.Join(remedy, "\n")
			default:
				res.Status = Pass
				res.Detail = strings.Join(details, "; ")
			}
			return res
		},
	}
}

// Connectivity checks that the hub answers.
//
// `probe` returns what the hub said and how long it took. A node that
// cannot reach its hub is the single most common ticket there is, and
// the useful part of the answer is which of the three ways it failed:
// no route, no TLS, or no hub.
func Connectivity(hub string, probe func(context.Context) (string, time.Duration, error)) Check {
	return Check{
		Name:  "connectivity",
		Roles: []string{RoleNode, RoleAPI},
		Run: func(ctx context.Context) Result {
			res := Result{Name: "connectivity"}
			if hub == "" {
				res.Status = Skip
				res.Detail = "no hub is configured; this node runs from local roots"
				res.Remedy = "Set `hub` in the configuration to manage this node from one."
				return res
			}
			answer, took, err := probe(ctx)
			if err != nil {
				res.Status = Fail
				res.Detail = fmt.Sprintf("%s did not answer: %v", hub, err)
				// Worded for any hub client, because the API runs this
				// check too and naming `halostat-node doctor` in its
				// output sends an operator to the wrong command.
				res.Remedy = "In order: is the name resolvable and the port reachable; does " +
					"the hub trust this client's certificate and this client the hub's; " +
					"is the hub running.\n" +
					"The certificate check reports that material separately — if it " +
					"passed, this is the network or the hub."
				return res
			}
			res.Status = Pass
			res.Detail = fmt.Sprintf("%s answered in %s: %s", hub, roughly(took), strings.TrimSpace(answer))
			return res
		},
	}
}

// ClockSkew compares this host's clock with the hub's.
//
// The hub decides every expiry — a job's window, a certificate's
// validity — from its own clock, so a node whose clock disagrees is a
// node whose jobs expire at times it does not expect. The measurement
// is the Date header on the hub's health response, which is accurate to
// a second: skew that matters here is minutes, and asking for better
// would mean a protocol change for no gain.
func ClockSkew(skew time.Duration, err error, tolerate time.Duration) Check {
	return Check{
		Name:  "clock skew against the hub",
		Roles: []string{RoleNode},
		Run: func(context.Context) Result {
			res := Result{Name: "clock skew against the hub"}
			if err != nil {
				res.Status = Skip
				res.Detail = "the hub's clock could not be read: " + err.Error()
				res.Remedy = "This needs the hub to answer; see the connectivity check."
				return res
			}
			ahead := "ahead of"
			d := skew
			if d < 0 {
				ahead, d = "behind", -d
			}
			if d > tolerate {
				res.Status = Warn
				res.Detail = fmt.Sprintf("this host is %s %s the hub", roughly(d), ahead)
				res.Remedy = "The hub decides when a job's window closes and when a " +
					"certificate is valid, from its own clock. A node that disagrees sees " +
					"jobs expire early or late.\nRun NTP on both."
				return res
			}
			res.Status = Pass
			res.Detail = fmt.Sprintf("within %s of the hub (%s %s)", roughly(tolerate), roughly(d), ahead)
			return res
		},
	}
}

// FileServerReachable checks that the tree a run compiles against can
// be read.
func FileServerReachable(source string, roots []string, err error) Check {
	return Check{
		Name:  "file server reachability",
		Roles: []string{RoleNode, RoleHub},
		Run: func(context.Context) Result {
			res := Result{Name: "file server reachability"}
			if err != nil {
				res.Status = Fail
				res.Detail = fmt.Sprintf("%s is not readable: %v", source, err)
				res.Remedy = "A state naming `salt://` or `halostat://` cannot be applied until " +
					"this works.\nFor local roots, check the paths exist and this account can " +
					"read them; for a hub, see the connectivity check."
				return res
			}
			if len(roots) == 0 {
				res.Status = Warn
				res.Detail = source + " is reachable and has no roots"
				res.Remedy = "Nothing can be served, so every `source:` will fail to resolve. " +
					"Set `file_roots`."
				return res
			}
			res.Status = Pass
			res.Detail = fmt.Sprintf("%s: %d root(s)", source, len(roots))
			return res
		},
	}
}

// PillarCompiles reports whether this node's pillar compiles.
//
// A pillar that does not compile is the failure that takes a whole
// estate out at once, because every state that reads it fails and the
// message names the template rather than the tree.
func PillarCompiles(err error, keys int) Check {
	return Check{
		Name:  "pillar compilation",
		Roles: []string{RoleNode, RoleHub},
		Run: func(context.Context) Result {
			res := Result{Name: "pillar compilation"}
			if err != nil {
				res.Status = Fail
				res.Detail = "the pillar does not compile: " + firstLine(err.Error())
				res.Remedy = "Every state that reads pillar fails until this does. " +
					"`halostat-node pillar items` shows the same error with the file in it."
				return res
			}
			res.Status = Pass
			res.Detail = fmt.Sprintf("compiles, %d top-level key(s)", keys)
			return res
		},
	}
}

// QuiesceState is what quiesces a node, as the node's own configuration
// and the agent's record of its last pillar say.
type QuiesceState struct {
	// By names each thing that quiesces the node, in the node's words:
	// "its configuration", "its pillar's quiesce".
	By []string
	// Allowlist is what still runs: the functions every source permits.
	Allowlist []string
	// RecordErr is the agent's record of the pillar's quiesce failing to
	// read, which the agent takes as quiesced.
	RecordErr error
}

// Quiesce reports whether the node is quiesced, and by what.
//
// A warning rather than a pass when it is, because a quiesced node and a
// broken one return the same refusals, and the first thing somebody
// running doctor on a node that "does nothing" needs is to be told which
// it is. Not a failure: somebody meant it.
//
// The pillar half is the agent's record and not a fresh compile. doctor
// is a separate process that compiles the node's local pillar, which on a
// node managed from a hub is not the pillar the agent runs with, so its
// own compile would answer a different question (DIVERGENCE 5.703).
func Quiesce(state QuiesceState) Check {
	return Check{
		Name:  "quiesce",
		Roles: []string{RoleNode},
		Run: func(context.Context) Result {
			res := Result{Name: "quiesce"}
			if len(state.By) == 0 {
				res.Status = Pass
				res.Detail = "not quiesced, by its configuration or by the last pillar the agent read"
				return res
			}
			res.Status = Warn
			runs := "runs nothing"
			if len(state.Allowlist) > 0 {
				runs = "runs only " + strings.Join(state.Allowlist, ", ")
			}
			res.Detail = fmt.Sprintf("quiesced by %s; %s", strings.Join(state.By, " and by "), runs)
			if state.RecordErr != nil {
				res.Detail += "; " + firstLine(state.RecordErr.Error())
			}
			res.Remedy = "Expected if somebody took this machine out of automation. A quiesce in the " +
				"configuration is lifted by setting `quiesce: false` and restarting the node; one in " +
				"the pillar by removing `quiesce` from the pillar, which the node reads again at its next job."
			return res
		},
	}
}

// DiskFree checks the directories this process writes to.
//
// Free bytes rather than a percentage: a 2% margin is comfortable on a
// large disk and nothing at all on a small one, and the thing that
// stops working is a write of a particular size.
func DiskFree(usage map[string]FreeSpace, warnBelow, failBelow uint64) Check {
	return Check{
		Name:  "disk space",
		Roles: []string{RoleNode, RoleHub},
		Run: func(context.Context) Result {
			res := Result{Name: "disk space"}
			if len(usage) == 0 {
				res.Status = Skip
				res.Detail = "none of this role's directories exist yet"
				res.Remedy = "They are created by `make install` or at first use. Nothing " +
					"writes to a directory that is not there, so there is nothing to measure."
				return res
			}
			names := make([]string, 0, len(usage))
			for name := range usage {
				names = append(names, name)
			}
			sort.Strings(names)

			var low, empty, fine []string
			unreportable := 0
			for _, name := range names {
				u := usage[name]
				if errors.Is(u.Err, ErrNotReportable) {
					unreportable++
					continue
				}
				if u.Err != nil {
					empty = append(empty, fmt.Sprintf("%s: %v", name, u.Err))
					continue
				}
				switch {
				case u.Free < failBelow:
					empty = append(empty, fmt.Sprintf("%s: %s free", name, bytesOf(u.Free)))
				case u.Free < warnBelow:
					low = append(low, fmt.Sprintf("%s: %s free", name, bytesOf(u.Free)))
				default:
					fine = append(fine, fmt.Sprintf("%s: %s free", name, bytesOf(u.Free)))
				}
			}
			if unreportable == len(usage) {
				res.Status = Skip
				res.Detail = fmt.Sprintf("free space cannot be read on this platform (%d directories)",
					unreportable)
				res.Remedy = "Go's `syscall` exposes neither statfs nor statvfs here. Check " +
					"the state and cache directories with the platform's own tool."
				return res
			}
			switch {
			case len(empty) > 0:
				res.Status = Fail
				res.Detail = strings.Join(append(empty, low...), "; ")
				res.Remedy = "A hub that cannot write a job record refuses the job; a node " +
					"that cannot write its spool loses returns.\nThe job cache and the event " +
					"bus both prune on a schedule — check `job_cache_retention`, `job_cache_max_size`, `event_retention` and `event_max_size` before " +
					"adding a disk."
			case len(low) > 0:
				res.Status = Warn
				res.Detail = strings.Join(low, "; ")
				res.Remedy = "Check `job_cache_retention` and `job_cache_max_size` for the job cache and `event_retention` and `event_max_size` for the " +
					"event bus; both prune by age and size and both default generously."
			default:
				res.Status = Pass
				res.Detail = strings.Join(fine, "; ")
			}
			return res
		},
	}
}

// FreeSpace is one directory's answer.
type FreeSpace struct {
	Free uint64
	Err  error
}

// ErrNotReportable is what Free returns where the platform has no way
// to ask.
//
// A sentinel rather than a message, because "this platform cannot tell
// you" and "this directory could not be read" are different answers and
// the check gives different ones back: the first is a skip with the
// reason, the second is a directory an operator should look at. The
// first version of this check collapsed them and reported "free space
// is not reportable on this platform" on Windows, where it is perfectly
// reportable and there was simply no directory yet to measure.
var ErrNotReportable = errors.New("free space is not reportable on this platform")

// QueueDepths reports what the hub has waiting.
//
// A queue that is deep is not itself wrong; a queue that is deep and
// staying deep is a consumer that has stopped. This reports the depth
// against the bound, because the bound is what turns a backlog into
// loss, and the reactor's queue drops the oldest when it is reached.
func QueueDepths(depths map[string]QueueDepth) Check {
	return Check{
		Name:  "queue depths",
		Roles: []string{RoleHub},
		Run: func(context.Context) Result {
			res := Result{Name: "queue depths"}
			if len(depths) == 0 {
				res.Status = Skip
				res.Detail = "nothing on this hub keeps a bounded queue"
				res.Remedy = "The reactor is what has one; it is not configured here."
				return res
			}
			names := make([]string, 0, len(depths))
			for name := range depths {
				names = append(names, name)
			}
			sort.Strings(names)

			var full, deep, fine []string
			for _, name := range names {
				q := depths[name]
				line := fmt.Sprintf("%s: %d of %d", name, q.Depth, q.Limit)
				switch {
				case q.Limit > 0 && q.Depth >= q.Limit:
					full = append(full, line)
				case q.Limit > 0 && q.Depth*2 >= q.Limit:
					deep = append(deep, line)
				default:
					fine = append(fine, line)
				}
			}
			switch {
			case len(full) > 0:
				res.Status = Fail
				res.Detail = strings.Join(append(full, deep...), "; ")
				res.Remedy = "A full reactor queue drops the oldest event to make room, and " +
					"the reaction that would have run never does.\nWatch " +
					"`halostat_reactor_dropped_total`; raise `reactor_queue_depth` or `reactor_workers`, or " +
					"find the reaction that is slow."
			case len(deep) > 0:
				res.Status = Warn
				res.Detail = strings.Join(deep, "; ")
				res.Remedy = "Over half full. It drops the oldest when it fills; see " +
					"`halostat_reactor_dropped_total` and the `reactor_workers` setting."
			default:
				res.Status = Pass
				res.Detail = strings.Join(fine, "; ")
			}
			return res
		},
	}
}

// QueueDepth is one queue's depth against its bound.
type QueueDepth struct {
	Depth int
	Limit int
}

// ExtensionSignatures checks that every extension this node would load
// is signed by a key it trusts.
//
// An unsigned extension is not a broken one — a development node runs
// them deliberately — so the answer depends on whether this node
// requires signatures. Where it does, an unsigned extension will not
// load and the state that calls it fails at apply time, which is a long
// way from here.
func ExtensionSignatures(required bool, extensions []ExtensionTrust) Check {
	return Check{
		Name:  "extension signatures",
		Roles: []string{RoleNode},
		Run: func(context.Context) Result {
			res := Result{Name: "extension signatures"}
			if len(extensions) == 0 {
				res.Status = Skip
				res.Detail = "no extensions are installed"
				res.Remedy = "Extensions live under the extension directory; there are none " +
					"to check."
				return res
			}
			var bad, unsigned, ok []string
			for _, e := range extensions {
				switch {
				case e.Err != nil:
					bad = append(bad, fmt.Sprintf("%s: %v", e.Name, e.Err))
				case !e.Signed:
					unsigned = append(unsigned, e.Name)
				default:
					ok = append(ok, e.Name)
				}
			}
			switch {
			case len(bad) > 0:
				res.Status = Fail
				res.Detail = strings.Join(bad, "; ")
				res.Remedy = "A signature that does not verify is not a missing one: the " +
					"bundle has changed since it was signed, or it was signed by a key this " +
					"node does not trust.\nRe-sign it, or add the key to `extension_trust_keys`."
			case len(unsigned) > 0 && required:
				res.Status = Fail
				res.Detail = fmt.Sprintf("%d unsigned: %s", len(unsigned), strings.Join(unsigned, ", "))
				res.Remedy = "This node requires signatures, so these will not load and any " +
					"state calling them fails at apply time.\nSign them, or clear " +
					"`extension_require_signature: false` on a node where that is deliberate."
			case len(unsigned) > 0:
				res.Status = Warn
				res.Detail = fmt.Sprintf("%d unsigned: %s (signatures are not required here)",
					len(unsigned), strings.Join(unsigned, ", "))
				res.Remedy = "They will load. Set `extension_require_signature` on a managed " +
					"node so that an extension nobody signed cannot run."
			default:
				res.Status = Pass
				res.Detail = fmt.Sprintf("%d signed by a trusted key", len(ok))
			}
			return res
		},
	}
}

// ModuleVerification reports which of the modules that change this
// machine have never been run against the tool they drive.
//
// # Why a diagnostic and not only a document
//
// Most of these modules work by running another program and reading
// what it says back, and a unit test cannot establish that half: it
// supplies the output, so it checks that the parser reads what the test
// author believed the program prints. That belief has been wrong, and
// the case that proves it is a firewall — `pf` matched no rule at all
// on a real host while its idempotence test passed, because the fixture
// was written in the module's own spelling.
//
// An operator deciding whether to point one of these at a production
// machine is entitled to that fact before they do it, from the command
// they already run, rather than from a document on a machine they are
// not looking at.
//
// # This is never a failure
//
// Nothing is wrong with the node. `Warn` is the whole range, and only
// for the modules that need root — a module that changes a machine with
// no privilege can be wrong without being dangerous, and grading those
// the same way is how a warning becomes something people scroll past.
func ModuleVerification(modules []ModuleTrust) Check {
	return Check{
		Name:  "module verification",
		Roles: []string{RoleNode, RoleHub},
		Run: func(context.Context) Result {
			res := Result{Name: "module verification"}
			if len(modules) == 0 {
				res.Status = Skip
				res.Detail = "no modules that change anything were reported"
				res.Remedy = "This build registered no mutating modules, which is unusual; " +
					"`sys.list_modules` says what it did register."
				return res
			}
			var root, other, demonstrated []string
			rootTotal := 0
			for _, m := range modules {
				if m.Root {
					rootTotal++
				}
				switch {
				case m.Demonstrated:
					demonstrated = append(demonstrated, m.Module)
				case m.Root:
					root = append(root, m.Module)
				default:
					other = append(other, m.Module)
				}
			}
			sort.Strings(root)
			sort.Strings(other)
			switch {
			case len(root) > 0:
				res.Status = Warn
				// Counted against the modules that need root, not
				// against every mutating module: a denominator that
				// includes things the numerator cannot is a ratio an
				// operator has to re-derive before they can use it.
				res.Detail = fmt.Sprintf(
					"%d of the %d modules that change this machine as root have not been "+
						"run against the tool they drive: %s",
					len(root), rootTotal, strings.Join(root, ", "))
				res.Remedy = "This is a statement about what has been demonstrated, not a " +
					"fault on this node: these modules may be entirely correct.\nWhat it " +
					"means is that if one of them does the wrong thing, halostat is not ruled " +
					"out as the cause.\n`sys.evidence` says what is assumed for each, and " +
					"docs/DIVERGENCE.md records why."
			case len(other) > 0:
				res.Status = Pass
				res.Detail = fmt.Sprintf(
					"every module that changes this machine as root has been run against its "+
						"tool; %d unprivileged ones have not", len(other))
			default:
				res.Status = Pass
				res.Detail = fmt.Sprintf("all %d modules that change this machine have been "+
					"run against the tool they drive", len(demonstrated))
			}
			return res
		},
	}
}

// ModuleTrust is one module's verification state, as `sys.evidence`
// reports it.
type ModuleTrust struct {
	Module string
	// Demonstrated is whether anything has run this module against the
	// program it drives.
	Demonstrated bool
	// Root is whether any of its mutating functions needs root, which is
	// what decides whether a gap is worth an operator's attention.
	Root bool
}

// ExtensionTrust is one extension's signature state.
type ExtensionTrust struct {
	Name   string
	Signed bool
	Err    error
}

// roughly renders a duration the way an operator says it.
func roughly(d time.Duration) string {
	switch {
	case d < time.Minute:
		if d < time.Second {
			return fmt.Sprintf("%dms", d.Milliseconds())
		}
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	}
}

// bytesOf renders a size in the unit a person would use.
func bytesOf(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for v := n / unit; v >= unit && exp < 4; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTP"[exp])
}

// firstLine reduces a multi-line error to one line for the table.
//
// A header is not an answer. A state or pillar compilation error reads
//
//	state compilation failed with 1 error(s):
//	  base/x.sls:12: <what is actually wrong>
//
// so taking the first line alone reported the count and dropped the
// error, every time, for the one check whose whole job is to say what
// is wrong. A first line ending in ":" is a header, and the line under
// it is what the operator needs.
func firstLine(s string) string {
	head, rest, found := strings.Cut(s, "\n")
	head = strings.TrimRight(head, " \t")
	if !found || !strings.HasSuffix(head, ":") {
		return head
	}
	for _, line := range strings.Split(rest, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			return head + " " + line
		}
	}
	return head
}

// DirsOf is the set of directories a role writes to, for DiskFree.
func DirsOf(paths ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range paths {
		if p == "" {
			continue
		}
		p = filepath.Clean(p)
		if seen[p] {
			continue
		}
		if _, err := os.Stat(p); err != nil {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// blocks multiplies a block count by a block size, whatever width the
// platform gave them.
//
// Declared without a build tag so the statfs files can share it. A
// negative count is nonsense and reads as none free rather than
// wrapping to something enormous.
func blocks[C int64 | uint64 | int32 | uint32, S int64 | uint64 | int32 | uint32](count C, size S) uint64 {
	if count <= 0 || size <= 0 {
		return 0
	}
	return uint64(count) * uint64(size)
}

// EvidenceState is what a node knows about its own SPEC 25.7 record.
type EvidenceState struct {
	// Enabled is the `evidence` setting.
	Enabled bool
	// Dir is where the chain lives, named in every message: a diagnostic
	// about a file is no use without the path.
	Dir string
	// OpenErr is why the chain could not be opened, if it could not. A
	// node whose record cannot be written keeps running -- one that
	// refused to start over its audit log would be a node no highstate
	// could reach to fix the audit log -- so this is the only place the
	// operator finds out.
	OpenErr error
	// Last is the most recent record, or nil where there is none.
	Last *EvidenceRecord
	// Segments is how many files hold the chain.
	Segments int
	// ReadErr is why the chain could not be read back.
	ReadErr error
}

// EvidenceRecord is the tail of the chain, as much of it as a diagnostic
// needs.
type EvidenceRecord struct {
	Seq  uint64
	Kind string
	TS   string
	// Lost is what the chain itself declares it failed to write before
	// this record.
	Lost int
}

// EvidenceChain reports whether this node is keeping SPEC 25.7's record.
//
// It does not verify the chain. Verification reads every segment, which
// is right for an investigation and wrong for a command an operator runs
// while something else is broken, so this answers the questions that are
// cheap -- is it on, can it be read, when did it last record anything --
// and names `verify-evidence` for the rest.
//
// The interesting failure is the quiet one. A node with `evidence: true`
// whose directory it cannot write keeps working perfectly and records
// nothing, and the record's whole value is that it was being kept before
// anybody wanted it. So an unusable directory is a failure here rather
// than a warning, and an empty chain on a node that is meant to be
// keeping one is a warning rather than a pass.
func EvidenceChain(state EvidenceState) Check {
	return Check{
		Name:  "evidence chain",
		Roles: []string{RoleNode},
		Run: func(context.Context) Result {
			res := Result{Name: "evidence chain"}
			if !state.Enabled {
				res.Status = Warn
				res.Detail = "this node keeps no local record of the jobs it accepts: `evidence` is off"
				res.Remedy = "SPEC 25.7's record is what an investigator has when the hub cannot " +
					"be trusted, and it is the node's only account of what it ran.\n" +
					"Set `evidence: true` unless something else keeps that record."
				return res
			}
			if state.OpenErr != nil {
				res.Status = Fail
				res.Detail = fmt.Sprintf("`evidence` is on and nothing is being recorded: %v", state.OpenErr)
				res.Remedy = fmt.Sprintf(
					"The node is running and its record is not being written, which is the "+
						"failure that looks like nothing at all.\nCheck that %s exists and "+
						"is writable by the account the agent runs as.", state.Dir)
				return res
			}
			if state.ReadErr != nil {
				res.Status = Fail
				res.Detail = fmt.Sprintf("the record in %s cannot be read: %v", state.Dir, state.ReadErr)
				res.Remedy = "`halostat-node verify-evidence` reports what it can read of the chain."
				return res
			}
			if state.Last == nil {
				res.Status = Warn
				res.Detail = fmt.Sprintf("the record in %s is empty", state.Dir)
				res.Remedy = "An agent writes a record when it starts, so an empty chain means " +
					"no agent has run since this was turned on.\nThis is expected on a node " +
					"that has only ever been used from the command line."
				return res
			}
			res.Status = Pass
			res.Detail = fmt.Sprintf("%d records in %d segment(s) in %s; the last is %s at %s",
				state.Last.Seq, state.Segments, state.Dir, state.Last.Kind, state.Last.TS)
			if state.Last.Lost > 0 {
				// The chain's own account of its holes, which is worth
				// more than silence and is not a pass: a record that
				// could not be written is a job nobody can account for.
				res.Status = Warn
				res.Detail += fmt.Sprintf("; the chain declares %d record(s) it could not write",
					state.Last.Lost)
				res.Remedy = "A record that could not be appended is a job with no entry. " +
					"The node's log says why each one failed, and a full disk is the usual reason."
			}
			return res
		},
	}
}
