package fileserver

import (
	"os"
	"sync"
	"time"
)

// DigestCache remembers the digest of a served file, so that the hub does
// not read and hash the whole file again for every node that asks for it.
//
// The hub hashes from the handle it is about to send the body from, so
// that a file replaced between two opens is never served under the other
// file's digest (DIVERGENCE 5.530). That made every fetch cost a full
// read and hash of the file before a byte went out, and on a hub serving
// a tree to many nodes it was most of the hub's CPU: SHA-256 was 62% of a
// hub's samples serving 16 MiB files across a 10 Gb link, and 38% serving
// a state tree of small ones (DIVERGENCE 5.785).
//
// The cache keeps 5.530's property by asking the handle, not the path.
// An entry is keyed by the open file's device and inode and the digest
// type, and holds the size, modification time and change time the file
// had when it was hashed; a lookup fstats the handle and uses the entry
// only when all three are unchanged. A file replaced by a rename is a
// new inode, so it misses. A file rewritten in place moves its change
// time, which nothing but the kernel can set, so it misses too, even if
// its modification time was put back.
//
// What timestamps cannot show is a change inside the clock's own
// granularity: a write in the same tick as the hash, on a filesystem that
// keeps whole seconds, leaves all three as they were. So a digest is
// kept only when the file's times are at least racyWindow older than the
// moment hashing began, as git does for its index's "racily clean"
// entries; a file that changed that recently is hashed every time until
// it has been still for that long. The digest is also not kept when the
// handle's size or times moved while it was being hashed.
//
// Where the platform gives no inode and change time (fileID), nothing is
// cached and every fetch is hashed, as before.
//
// The zero value is ready to use, and a nil cache hashes every time.
type DigestCache struct {
	mu      sync.Mutex
	entries map[digestKey]digestEntry
	// now is the clock racyWindow is measured against; nil is time.Now.
	now func() time.Time
}

// racyWindow is how long a file's times must be in the past before its
// digest is kept. Two seconds covers a filesystem that stores whole
// seconds (FAT keeps two) and the clock of the machine that wrote the
// file being slightly ahead of this one's.
const racyWindow = 2 * time.Second

// maxDigestEntries bounds the cache. A tree larger than this is served
// correctly and only hashed more often: when the cache is full it is
// emptied and refilled, which is simpler than an eviction order and costs
// one hash a file per refill.
const maxDigestEntries = 1 << 16

type digestKey struct {
	dev, ino uint64
	hashType string
}

// fileStamp is what must be unchanged for a kept digest to be used.
type fileStamp struct {
	size         int64
	mtime, ctime int64 // nanoseconds since the epoch
}

type digestEntry struct {
	stamp     fileStamp
	algorithm string
	digest    string
}

// HashFile answers with the digest of the file open in f, as the
// package's HashFile does, from the cache where the handle shows the
// file is the one hashed before. cached says which it was. f is left at
// its start either way.
func (c *DigestCache) HashFile(f *os.File, hashType string) (algorithm, digest string, cached bool, err error) {
	if hashType == "" {
		hashType = "sha256"
	}
	if c == nil {
		algorithm, digest, err = HashFile(f, hashType)
		return algorithm, digest, false, err
	}
	key, before, ok := identify(f, hashType)
	if !ok {
		algorithm, digest, err = HashFile(f, hashType)
		return algorithm, digest, false, err
	}
	c.mu.Lock()
	e, found := c.entries[key]
	c.mu.Unlock()
	if found && e.stamp == before {
		if _, err := f.Seek(0, 0); err != nil {
			return "", "", false, err
		}
		return e.algorithm, e.digest, true, nil
	}

	clock := time.Now
	if c.now != nil {
		clock = c.now
	}
	began := clock().UnixNano()
	algorithm, digest, err = HashFile(f, hashType)
	if err != nil {
		return "", "", false, err
	}
	_, after, ok := identify(f, hashType)
	settled := began-max(before.mtime, before.ctime) >= int64(racyWindow)
	if ok && after == before && settled {
		c.mu.Lock()
		if c.entries == nil || len(c.entries) >= maxDigestEntries {
			c.entries = make(map[digestKey]digestEntry)
		}
		c.entries[key] = digestEntry{stamp: before, algorithm: algorithm, digest: digest}
		c.mu.Unlock()
	}
	return algorithm, digest, false, nil
}

// identify reads the key and stamp of the file open in f, from the
// handle. ok is false where the platform cannot say.
func identify(f *os.File, hashType string) (digestKey, fileStamp, bool) {
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return digestKey{}, fileStamp{}, false
	}
	dev, ino, mtime, ctime, ok := fileID(info)
	if !ok {
		return digestKey{}, fileStamp{}, false
	}
	return digestKey{dev: dev, ino: ino, hashType: hashType},
		fileStamp{size: info.Size(), mtime: mtime, ctime: ctime}, true
}
