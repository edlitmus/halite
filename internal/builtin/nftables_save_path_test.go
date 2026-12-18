package builtin

import "testing"

// save writes only the file a boot-time restore reads. It wrote a listing
// with caller-chosen comments to any path as root (finding 103 of the
// 2026-12-10 audit, DIVERGENCE 5.932).
func TestNFTablesSaveWritesOnlyTheRestoreFile(t *testing.T) {
	for path, want := range map[string]bool{
		"/etc/nftables.conf":           true,
		"/etc/sysconfig/nftables.conf": true,
		"/etc/./nftables.conf":         true,
		"/etc/cron.d/x":                false,
		"/etc/sudoers.d/nft":           false,
		"/etc/nftables.conf/../passwd": false,
		"nftables.conf":                false,
	} {
		if got := nftSavePathAllowed(path); got != want {
			t.Errorf("%s: allowed %v, want %v", path, got, want)
		}
	}
}
