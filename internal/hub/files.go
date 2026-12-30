package hub

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/halostat/halostat/internal/fileserver"
	"github.com/halostat/halostat/internal/tracing"
	"github.com/halostat/halostat/internal/transport"
)

// files serves SPEC 6.2's two file endpoints:
//
//	GET /v1/files/{env}          the manifest for an environment or subtree
//	GET /v1/files/{env}/{path}   one file
//
// Containment is enforced by fileserver.Roots on both, which is the
// point of routing them through the same resolver the node's local
// tree uses: Salt's CVE-2020-11652 was a traversal in exactly this code
// path, and having one implementation of the check means there is one
// place for it to be right.
func (s *Server) files(w http.ResponseWriter, r *http.Request, nodeID string) {
	// Wrapped for the whole handler, so a refusal is counted with the
	// code it was refused with: a metric that counts only what was
	// served answers the wrong half of "is the file server healthy".
	counted := &countingWriter{ResponseWriter: w, status: http.StatusOK}
	defer func() { s.countFileRequest(counted) }()
	w = counted

	if s.Files == nil {
		transport.WriteError(w, http.StatusServiceUnavailable, transport.CodeInternal,
			errors.New("this hub serves no files; set file_roots"))
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, transport.PathFiles)
	env, path, _ := strings.Cut(rest, "/")
	if env == "" {
		transport.WriteError(w, http.StatusBadRequest, transport.CodeMalformed,
			errors.New("a file request names an environment: /v1/files/{env}/{path}"))
		return
	}
	if !s.servesEnv(env) {
		transport.WriteError(w, http.StatusNotFound, transport.CodeRefused,
			fmt.Errorf("this hub serves no environment %q", env))
		return
	}
	if err := s.Files.ReservedProblem(env); err != nil {
		// The whole environment, listing and every file, and not only the
		// stray file: an environment whose reserved directory holds
		// something else is not one this hub can vouch for the shape of.
		// A node requiring signed content would refuse it anyway; one that
		// does not would otherwise apply it unchanged, and the rule would
		// then be one only the careful kept.
		s.warnReserved(env, err)
		transport.WriteError(w, http.StatusConflict, transport.CodeRefused,
			fmt.Errorf("this hub refuses to serve environment %q: %w", env, err))
		return
	}
	if path == "" {
		s.manifest(w, r, env)
		return
	}
	s.file(w, r, nodeID, env, path)
}

// warnReserved logs a dirty `_halite/` once per environment and problem,
// rather than once per file a highstate asks for, which would be a few
// hundred identical lines a run.
func (s *Server) warnReserved(env string, err error) {
	if previous, seen := s.reservedWarned.Swap(env, err.Error()); seen && previous == err.Error() {
		return
	}
	s.warn("refusing to serve an environment whose _halite/ holds something other than "+
		"the signed manifest and its signature", "env", env, "error", err.Error())
}

func (s *Server) servesEnv(env string) bool {
	for _, e := range s.Files.Envs() {
		if e == env {
			return true
		}
	}
	return false
}

// manifest answers with the path list, hashes, and sizes.
func (s *Server) manifest(w http.ResponseWriter, r *http.Request, env string) {
	prefix := r.URL.Query().Get("prefix")
	key := listingKey{roots: s.Files, env: env, prefix: prefix, hashT: s.HashType}
	m, err := s.listings.get(s.now(), key, func() (*fileserver.Manifest, error) {
		return s.Files.ManifestCached(env, prefix, s.HashType, &s.digests)
	})
	if errors.Is(err, fileserver.ErrOutsideRoot) {
		s.warn("a file listing tried to leave the root", "env", env, "prefix", prefix)
		transport.WriteError(w, http.StatusForbidden, transport.CodeRefused, err)
		return
	}
	if err != nil {
		transport.WriteError(w, http.StatusInternalServerError, transport.CodeInternal, err)
		return
	}
	transport.WriteJSON(w, http.StatusOK, m)
}

// file answers with one file's contents.
//
// http.ServeContent does the conditional request and the Range
// handling, which SPEC 13.5 asks for and which is a great deal of
// fiddly code to get wrong by hand.
func (s *Server) file(w http.ResponseWriter, r *http.Request, nodeID, env, path string) {
	// The hub's half of SPEC 26.3's file-transfer span, continuing the
	// node's trace through the `traceparent` its client sent.
	//
	// It is the other end of the node's span rather than a second span
	// for the same thing: what it separates is the time the hub spent
	// resolving, hashing and writing the file from the time the transfer
	// took, and those are two different problems with two different
	// answers. A request with no `traceparent` -- an untraced node, or a
	// node older than this -- produces no span at all rather than a
	// root, because a file transfer with no job above it is a fragment
	// nobody can use.
	var span *tracing.Span
	if parent := tracing.Extract(r.Header); parent.IsValid() {
		span = s.Tracer.StartSpan(parent, "file serve", tracing.KindServer)
		defer span.End()
		span.SetAttr("halostat.file.env", env)
		span.SetAttr("halostat.file.uri", path)
		span.SetAttr("halostat.node", nodeID)
	}

	resolved, err := s.Files.Resolve(env, path)
	if errors.Is(err, fileserver.ErrOutsideRoot) {
		s.warn("a file request tried to leave the root",
			"node_id", nodeID, "env", env, "path", path)
		span.Fail(err)
		transport.WriteError(w, http.StatusForbidden, transport.CodeRefused, err)
		return
	}
	if err != nil {
		transport.WriteError(w, http.StatusNotFound, transport.CodeRefused,
			fmt.Errorf("%s is not served from the %q environment", path, env))
		return
	}
	file, err := os.Open(resolved)
	if err != nil {
		transport.WriteError(w, http.StatusNotFound, transport.CodeRefused,
			fmt.Errorf("%s is not served from the %q environment", path, env))
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.IsDir() {
		transport.WriteError(w, http.StatusNotFound, transport.CodeRefused,
			fmt.Errorf("%s is not a file", path))
		return
	}

	// The digest is the entity tag, so a node that already has the file
	// gets a 304 and no body. Modification time would be wrong here: a
	// tree redeployed from git has new timestamps and identical
	// contents, and re-sending the estate's whole tree on every deploy
	// is what makes Salt's file server the bottleneck it is.
	//
	// A file that cannot be hashed is not served. It used to go out with
	// no digest, and the node took a missing digest as nothing to check;
	// under `hash_type: sha3-256`, which nothing here knew, that was every
	// file (DIVERGENCE 5.469). The node now refuses such a body too, so
	// this is about saying why, here, where the operator can fix it.
	//
	// Hashed from the handle the body is sent from, not from the path: a
	// file replaced between the two opens was served as the old body under
	// the new digest (DIVERGENCE 5.530). The digest comes from the cache
	// when the handle's inode, size and times say the file is the one
	// hashed before, which the cache checks on the handle too; hashing on
	// every fetch was most of the hub's CPU serving a tree (5.785).
	if s.fileAfterOpen != nil {
		s.fileAfterOpen()
	}
	algorithm, digest, _, err := s.digests.HashFile(file, s.HashType)
	if err != nil {
		s.warn("a served file could not be hashed, so it was not sent",
			"env", env, "path", path, "error", err.Error())
		span.Fail(err)
		transport.WriteError(w, http.StatusInternalServerError, transport.CodeInternal,
			fmt.Errorf("%s could not be hashed, so it was not sent", path))
		return
	}
	w.Header().Set("ETag", `"`+algorithm+":"+digest+`"`)
	w.Header().Set("X-Halostat-Hash", algorithm+":"+digest)
	w.Header().Set("Content-Type", "application/octet-stream")
	span.SetAttr("halostat.file.bytes", info.Size())
	// Whether the node already had it. This is the attribute the node's
	// own span cannot carry -- it sits below that seam -- and it is the
	// one that answers "is this tree being re-sent on every run".
	span.SetAttr("halostat.file.not_modified", matchesETag(r, algorithm, digest))
	http.ServeContent(w, r, info.Name(), info.ModTime(), file)
}

// matchesETag reports whether the request already carries the digest
// this file has, which is what `http.ServeContent` is about to turn
// into a 304.
//
// Read here rather than inferred from the status, because
// `http.ServeContent` writes the response itself and the handler never
// sees what it decided.
func matchesETag(r *http.Request, algorithm, digest string) bool {
	if algorithm == "" || digest == "" {
		return false
	}
	return strings.Contains(r.Header.Get("If-None-Match"), algorithm+":"+digest)
}
