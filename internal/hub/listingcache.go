package hub

import (
	"sync"
	"time"

	"github.com/halostat/halostat/internal/fileserver"
)

// listingCacheFor is how long a file listing is answered from memory.
//
// A listing walks and stats the whole environment, or the part under its
// prefix, and a node may ask as often as it likes: one node repeating the
// request kept the hub walking the tree (finding 107 of the 2026-12-10
// audit). 5.937 took the hashing out of that through the DigestCache; this
// takes out the walk for a repeat, so a node asking a thousand times a
// second costs one walk every listingCacheFor per listing it asks for
// (DIVERGENCE 5.978).
//
// The cost is staleness: a file added or removed on the hub can be missing
// from, or still in, a listing for this long. A file's contents are not
// cached here, only which files there are, and a fetch reads the file as
// it is. Two seconds is shorter than an operator takes to edit a file and
// start a run, and long enough that a flood is one walk among thousands of
// requests.
const listingCacheFor = 2 * time.Second

// listingCacheMax bounds the entries kept. A prefix is the caller's, so
// the keys are too, and a node naming a new prefix each time would
// otherwise grow the map until entries expired. Past this, expired entries
// are dropped first, and if none have, the whole map is: a cache that
// forgets is slower, and one that cannot is a leak.
const listingCacheMax = 4096

type listingKey struct {
	roots              *fileserver.Roots
	env, prefix, hashT string
}

// listingEntry is one listing, or one being made. done is closed when m and
// err are set; a request that finds an entry not yet done waits for it,
// so the same listing asked for at once is walked once.
type listingEntry struct {
	done chan struct{}
	made time.Time
	m    *fileserver.Manifest
	err  error
}

type listingCache struct {
	mu      sync.Mutex
	entries map[listingKey]*listingEntry
}

// get answers a listing from the cache, or makes it with list. An error is
// handed to everybody waiting on that walk and not kept, so the next
// request tries again.
func (c *listingCache) get(now time.Time, key listingKey, list func() (*fileserver.Manifest, error)) (*fileserver.Manifest, error) {
	c.mu.Lock()
	if c.entries == nil {
		c.entries = map[listingKey]*listingEntry{}
	}
	if e, ok := c.entries[key]; ok {
		select {
		case <-e.done:
			if now.Sub(e.made) < listingCacheFor {
				c.mu.Unlock()
				return e.m, e.err
			}
		default:
			c.mu.Unlock()
			<-e.done
			return e.m, e.err
		}
	}
	if len(c.entries) >= listingCacheMax {
		c.prune(now)
	}
	e := &listingEntry{done: make(chan struct{}), made: now}
	c.entries[key] = e
	c.mu.Unlock()

	e.m, e.err = list()
	close(e.done)
	if e.err != nil {
		c.mu.Lock()
		if c.entries[key] == e {
			delete(c.entries, key)
		}
		c.mu.Unlock()
	}
	return e.m, e.err
}

// prune drops expired entries, or every finished entry if none had
// expired. Called with mu held. An entry still being made is kept, since
// requests are waiting on it.
func (c *listingCache) prune(now time.Time) {
	before := len(c.entries)
	for k, e := range c.entries {
		select {
		case <-e.done:
			if now.Sub(e.made) >= listingCacheFor {
				delete(c.entries, k)
			}
		default:
		}
	}
	if len(c.entries) < before {
		return
	}
	for k, e := range c.entries {
		select {
		case <-e.done:
			delete(c.entries, k)
		default:
		}
	}
}
