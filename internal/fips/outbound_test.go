package fips

import (
	"crypto/tls"
	"crypto/x509"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// **An outbound connection holds to the approved groups in FIPS mode**,
// on a real handshake against a server limited to each group in turn,
// and is left alone outside it. Before DIVERGENCE 5.796 a FIPS node's
// LDAP, OIDC, SMTP, syslog, webhook, remote-source and AWS connections
// all negotiated P-256 with a server that offered it, while SPEC 27.4
// said FIPS mode held key exchange to the approved groups.
//
// Runs in both modes: `make fips-test` is the one that checks the
// refusals, `make test` the one that checks the default build. Outside
// FIPS mode a 256-bit elliptic-curve exchange on its own, X25519 or
// P-256, is refused as well: go.mod sets tlskex=no256ecc for every binary
// and test of this module (issue 1207, DIVERGENCE 5.981).
func TestAnOutboundConnectionHoldsToTheApprovedGroupsInFIPSMode(t *testing.T) {
	cases := []struct {
		name    string
		server  []tls.CurveID
		refused bool // in FIPS mode
		// outside FIPS mode: X25519 and P-256 alone, by tlskex=no256ecc,
		// and ML-KEM-1024 alone, which Go supports and does not offer
		// unless asked, and Client does not ask there
		refusedDefault bool
	}{
		{"P-256 only", []tls.CurveID{tls.CurveP256}, true, true},
		{"X25519 only", []tls.CurveID{tls.X25519}, true, true},
		{"X25519MLKEM768 only", []tls.CurveID{tls.X25519MLKEM768}, true, false},
		{"SecP256r1MLKEM768 only", []tls.CurveID{tls.SecP256r1MLKEM768}, true, false},
		{"P-521 only", []tls.CurveID{tls.CurveP521}, true, false},
		{"P-384 only", []tls.CurveID{tls.CurveP384}, false, false},
		{"SecP384r1MLKEM1024 only", []tls.CurveID{tls.SecP384r1MLKEM1024}, false, false},
		{"MLKEM1024 only", []tls.CurveID{tls.MLKEM1024}, false, true},
	}
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		for _, c := range cases {
			if version == tls.VersionTLS12 && !slices.Contains([]tls.CurveID{tls.CurveP256, tls.CurveP384, tls.CurveP521, tls.X25519}, c.server[0]) {
				continue // TLS 1.2 has no post-quantum groups
			}
			name := map[uint16]string{tls.VersionTLS12: "TLS1.2 ", tls.VersionTLS13: "TLS1.3 "}[version] + c.name
			t.Run(name, func(t *testing.T) {
				srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
				srv.Config.ErrorLog = log.New(io.Discard, "", 0)
				srv.TLS = &tls.Config{CurvePreferences: c.server, MinVersion: version, MaxVersion: version}
				srv.StartTLS()
				defer srv.Close()
				pool := x509.NewCertPool()
				pool.AddCert(srv.Certificate())

				cfg := Client(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12})
				conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), cfg)
				refused := (Restricted() && c.refused) || (!Restricted() && c.refusedDefault)
				if refused {
					if err == nil {
						conn.Close()
						t.Fatalf("FIPS mode %v negotiated with a server offering only %s", Restricted(), c.name)
					}
					return
				}
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				defer conn.Close()
				got := conn.ConnectionState().CurveID
				if got != c.server[0] {
					t.Errorf("negotiated %v; the server offered only %v", got, c.server[0])
				}
			})
		}
	}
}

// GODEBUG=tlskex=all, given when the process starts, lets a 256-bit
// exchange through again: the way go.mod's comment tells an operator to
// reach a server that offers nothing better. tlskex is an immutable
// setting, so this is the only way in, and it is checked in a child
// process because this one's value was fixed when it started.
func TestTLSKexAllAtStartLetsA256BitExchangeThrough(t *testing.T) {
	if os.Getenv("HALITE_TLSKEX_CHILD") == "1" {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		srv.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}
		srv.StartTLS()
		defer srv.Close()
		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())
		conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), Client(&tls.Config{RootCAs: pool}))
		if err != nil {
			t.Fatalf("with GODEBUG=tlskex=all an X25519-only server was refused: %v", err)
		}
		conn.Close()
		return
	}
	if Restricted() {
		t.Skip("FIPS mode refuses X25519 whatever tlskex says")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^TestTLSKexAllAtStartLetsA256BitExchangeThrough$", "-test.count=1")
	cmd.Env = append(os.Environ(), "HALITE_TLSKEX_CHILD=1", "GODEBUG=tlskex=all")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the child run failed: %v\n%s", err, out)
	}
}

// Transport is DefaultTransport outside FIPS mode and, in it, a shared
// one whose TLS configuration went through Client. Shared, because
// internal/awskms makes an http.Client per request.
func TestTransportCarriesTheGroupsInFIPSMode(t *testing.T) {
	rt := Transport()
	if !Restricted() {
		if rt != http.DefaultTransport {
			t.Error("outside FIPS mode Transport is not http.DefaultTransport")
		}
		return
	}
	if Transport() != rt {
		t.Error("Transport built a new round tripper on the second call")
	}
	ht, ok := rt.(*http.Transport)
	if !ok {
		t.Fatalf("Transport is a %T", rt)
	}
	if ht.TLSClientConfig == nil || !slices.Equal(ht.TLSClientConfig.CurvePreferences, ApprovedGroups()) {
		t.Errorf("the FIPS transport offers %v", ht.TLSClientConfig)
	}
	if ht.Proxy == nil {
		t.Error("the FIPS transport lost DefaultTransport's proxy setting")
	}
}

func TestLegacyDigestIsRefusedOnlyInFIPSMode(t *testing.T) {
	for _, a := range []string{"md5", "MD5", "sha1", "SHA1"} {
		err := LegacyDigest(a, "source_hash")
		if Restricted() != (err != nil) {
			t.Errorf("%s in FIPS mode %v: %v", a, Restricted(), err)
		}
		if err != nil && !strings.Contains(err.Error(), "source_hash") {
			t.Errorf("the refusal does not name its use: %v", err)
		}
	}
	for _, a := range []string{"sha256", "sha384", "sha512", "sha3-256"} {
		if err := LegacyDigest(a, "x"); err != nil {
			t.Errorf("%s was refused: %v", a, err)
		}
	}
}

// outboundExempt is every tls.Config, http.Client or http.Transport
// literal in production code that does not go through Client, Transport
// or internal/transport's approvedCurves where it is written, with the
// reason. Keyed by file and enclosing function.
var outboundExempt = map[string]string{
	// Built, then passed to approvedCurves at the end of the function.
	"internal/transport/tls.go:ServerConfig": "approvedCurves(cfg) on return",
	// A directory for tests, serving; a server, not an outbound client.
	"internal/ldap/testdirectory.go:selfSignedFor": "the test directory's own listener",
}

// **Every outbound client goes through the FIPS helpers**, read from the
// source rather than trusted to a list somebody keeps. A tls.Config
// literal must be the argument of fips.Client or approvedCurves; an
// http.Client literal must name its Transport, because a nil one is
// http.DefaultTransport and Go's groups; an http.Transport literal must
// name its TLSClientConfig, for the same reason. DIVERGENCE 5.796 found
// fourteen clients that did none of these.
func TestEveryOutboundClientGoesThroughTheFIPSHelpers(t *testing.T) {
	root := filepath.Join("..", "..")
	fset := token.NewFileSet()
	var found []string
	seen := map[string]bool{}
	for _, dir := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && (d.Name() == "testdata" || d.Name() == "vendor") {
				return filepath.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				key := rel + ":" + fn.Name.Name
				wrapped := map[ast.Expr]bool{}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					if call, ok := n.(*ast.CallExpr); ok && isHelper(call.Fun) {
						for _, a := range call.Args {
							wrapped[unwrapAddr(a)] = true
						}
					}
					return true
				})
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					lit, ok := n.(*ast.CompositeLit)
					if !ok {
						return true
					}
					var problem string
					switch typeName(lit.Type) {
					case "tls.Config":
						if !wrapped[lit] {
							problem = "a tls.Config not passed to fips.Client or approvedCurves"
						}
					case "http.Client":
						if !hasField(lit, "Transport") {
							problem = "an http.Client with no Transport, so Go's default groups"
						}
					case "http.Transport":
						if !hasField(lit, "TLSClientConfig") {
							problem = "an http.Transport with no TLSClientConfig, so Go's default groups"
						}
					}
					if problem == "" {
						return true
					}
					if _, ok := outboundExempt[key]; ok {
						seen[key] = true
						return true
					}
					found = append(found, fset.Position(lit.Pos()).String()+": "+problem)
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range found {
		t.Error(f)
	}
	for key := range outboundExempt {
		if !seen[key] {
			t.Errorf("%s is exempt and has nothing to exempt; take it off the list", key)
		}
	}
}

func isHelper(fun ast.Expr) bool {
	switch f := fun.(type) {
	case *ast.Ident:
		return f.Name == "approvedCurves" || f.Name == "ApprovedCurves" || f.Name == "Client"
	case *ast.SelectorExpr:
		x, ok := f.X.(*ast.Ident)
		return ok && ((x.Name == "fips" && f.Sel.Name == "Client") ||
			(x.Name == "transport" && f.Sel.Name == "ApprovedCurves"))
	}
	return false
}

func unwrapAddr(e ast.Expr) ast.Expr {
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.AND {
		return u.X
	}
	return e
}

func typeName(e ast.Expr) string {
	if s, ok := e.(*ast.SelectorExpr); ok {
		if x, ok := s.X.(*ast.Ident); ok {
			return x.Name + "." + s.Sel.Name
		}
	}
	return ""
}

func hasField(lit *ast.CompositeLit, name string) bool {
	for _, e := range lit.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok {
			if id, ok := kv.Key.(*ast.Ident); ok && id.Name == name {
				return true
			}
		}
	}
	return false
}
