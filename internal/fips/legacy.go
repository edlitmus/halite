package fips

import (
	"fmt"
	"strings"
)

// LegacyDigest refuses MD5 and SHA-1 in FIPS mode, naming the use that
// asked for one; outside FIPS mode it allows both.
//
// SPEC 27.4 said SHA-1 was unavailable in FIPS mode, and it was not:
// the service runs GODEBUG=fips140=on, which leaves non-approved
// algorithms reachable (DIVERGENCE 1.10), and halite added no check of
// its own, so `source_hash: md5=…`, `hashutil.md5` and the `md5` and
// `sha1` template filters all worked on a FIPS host (DIVERGENCE 5.796).
//
// What this covers is the uses where an operator chose the digest. The
// three uses of SHA-1 a standard fixes are not refused, because nothing
// halite could choose instead would interoperate and none of them rests
// on collision resistance: RFC 6455's WebSocket accept key, RFC 5280's
// subject key identifier, and RFC 9562's version 5 UUID (the `uuid`
// filter). Each names this function in a comment where it is computed.
func LegacyDigest(algorithm, use string) error {
	a := strings.ToLower(algorithm)
	if a != "md5" && a != "sha1" {
		return nil
	}
	if !Restricted() {
		return nil
	}
	return fmt.Errorf("%s refuses %s in FIPS mode: it is not an approved digest (SPEC 27.4); "+
		"publish or pin a SHA-256, SHA-384 or SHA-512 digest instead", use, a)
}
