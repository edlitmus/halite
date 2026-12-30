package builtin

import (
	"crypto/md5"
	"crypto/sha1"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/halostat/halostat/internal/fips"
	"github.com/halostat/halostat/internal/value"
)

// **A source_hash in MD5 or SHA-1 is refused in FIPS mode**, before
// anything is unpacked, and accepted with its warning outside it. Before
// DIVERGENCE 5.796 a FIPS node verified an archive against an MD5 digest
// and extracted it, while SPEC 27.4 said such digests were unavailable.
// archive.extracted goes through verifySourceHashFile and then
// verifySourceHash, the path file.managed's remote sources take too.
func TestALegacySourceHashIsRefusedInFIPSMode(t *testing.T) {
	body, _ := tarballFixture(t)
	m := md5.Sum(body)
	s := sha1.Sum(body)
	for _, sum := range []string{
		"md5=" + hex.EncodeToString(m[:]),
		hex.EncodeToString(s[:]), // a bare 40-character digest is SHA-1
	} {
		t.Run(sum[:4], func(t *testing.T) {
			server, _ := archiveServer(t, body, "", "")
			dest := filepath.Join(t.TempDir(), "usr-lib")
			res := run(t, New(), "archive.extracted", value.MapOf(
				"name", dest, "source", server.URL+"/jdk.tar.gz", "source_hash", sum,
			), false)

			_, statErr := os.Stat(filepath.Join(dest, "jdk17", "bin", "java"))
			if !fips.Restricted() {
				if !res.Succeeded() || statErr != nil {
					t.Fatalf("outside FIPS mode a matching %s digest was refused: %q", sum[:4], res.Comment)
				}
				return
			}
			if res.Succeeded() {
				t.Fatalf("FIPS mode accepted a legacy source_hash: %q", res.Comment)
			}
			if !strings.Contains(res.Comment, "FIPS mode") {
				t.Errorf("the refusal does not say why: %q", res.Comment)
			}
			if statErr == nil {
				t.Error("the archive was extracted although its digest was refused")
			}
		})
	}
}

// hashutil.md5 and hashutil.sha1 refuse in FIPS mode; sha256 does not.
func TestLegacyHashutilFunctionsAreRefusedInFIPSMode(t *testing.T) {
	r := New()
	c := newCtx(false)
	for _, fn := range []string{"hashutil.md5", "hashutil.sha1"} {
		_, err := r.Exec.Call(c, fn, value.MapOf("value", "abc"))
		if fips.Restricted() != (err != nil) {
			t.Errorf("%s in FIPS mode %v: %v", fn, fips.Restricted(), err)
		}
		if err != nil && !strings.Contains(err.Error(), fn) {
			t.Errorf("the refusal does not name %s: %v", fn, err)
		}
	}
	if _, err := r.Exec.Call(c, "hashutil.sha256", value.MapOf("value", "abc")); err != nil {
		t.Errorf("hashutil.sha256 was refused: %v", err)
	}
}
