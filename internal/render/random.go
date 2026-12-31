package render

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"github.com/halostat/halostat/internal/atomicfile"
	"github.com/halostat/halostat/internal/fileperm"
)

// randomKey is the secret every render in this process keys its template
// random source from: the node's on a node, the hub's on a hub. Nil until
// UseRandomKey is called, and a render with none draws unrepeatably from
// crypto/rand rather than predictably.
var randomKey atomic.Pointer[[]byte]

// RandomKeyFile is the name of the key in pki_dir.
const RandomKeyFile = "template-random.key"

// randomKeySize is the key's length: 32 bytes, an HMAC-SHA-256 key of the
// hash's own size.
const randomKeySize = 32

// keyLoader reads the key file the first time a render needs it.
type keyLoader struct {
	once sync.Once
	path string
	warn func(error)
	key  []byte
}

var loader atomic.Pointer[keyLoader]

// UseRandomKeyFile names the file this process's key is kept in, to be
// read -- or made, the first time -- on the first render that needs it,
// and not before: `halostat-node enroll`, `--help`, and a `call` run by a
// user who cannot read pki_dir have no business making key material.
// A node and a hub call it as they start. warn hears why there is no
// key, when there is none; the render then goes on, unrepeatably.
func UseRandomKeyFile(path string, warn func(error)) {
	loader.Store(&keyLoader{path: path, warn: warn})
}

// UseRandomKey gives this process the key its templates' random filters
// are derived from (DIVERGENCE 5.799) directly, and takes precedence over
// UseRandomKeyFile. For tests, and for a caller that holds the key some
// other way.
//
// Process-wide rather than an Options field, because a render is set up
// in six places -- the state and pillar compilers, file.managed's
// templates, reactions, and the two `render` commands -- and four of them
// never carried random_seed at all. A field every one of them had to
// remember is the next one somebody adds forgetting it, and the cost of
// forgetting is a template whose draws change on every run. Nil clears
// the key and any key file named, for tests.
func UseRandomKey(key []byte) {
	if key == nil {
		randomKey.Store(nil)
		loader.Store(nil)
		return
	}
	k := append([]byte(nil), key...)
	randomKey.Store(&k)
}

// TemplateRandomSeed is the seed this render's templates draw from:
// HMAC-SHA-256 under the process's key over the node ID and the file, so
// it is stable across runs, differs between machines and between files
// (1.6), and cannot be computed without the key. RandomSeed, when set, is
// a seed derived already -- by the render sandbox's parent, so that the
// key itself never enters the unprivileged child -- and is used as it is.
// Empty when there is no key, which the template engine takes as "draw
// from crypto/rand".
func (o Options) TemplateRandomSeed() string {
	if o.RandomSeed != "" {
		return o.RandomSeed
	}
	k := currentRandomKey()
	if k == nil {
		return ""
	}
	mac := hmac.New(sha256.New, k)
	mac.Write([]byte(o.NodeID + "\x00" + o.File))
	return hex.EncodeToString(mac.Sum(nil))
}

func currentRandomKey() []byte {
	if k := randomKey.Load(); k != nil {
		return *k
	}
	l := loader.Load()
	if l == nil {
		return nil
	}
	l.once.Do(func() {
		k, err := LoadOrCreateRandomKey(l.path)
		if err != nil {
			if l.warn != nil {
				l.warn(err)
			}
			return
		}
		l.key = k
	})
	return l.key
}

// LoadOrCreateRandomKey reads the key at path, making it first if there
// is none: 32 bytes from crypto/rand, written 0600 into a directory made
// 0700 if it is missing.
//
// A file of the wrong length is an error rather than a key to be
// replaced, because replacing it changes every value every template on
// the machine draws, once, without anybody having asked; an operator who
// wants that deletes the file. The one exception is an empty file, which
// is what a crash between creating it and writing it leaves, and which
// never held a key that anything was drawn from.
//
// Two processes making the key at once is handled by O_EXCL -- the second
// finds the first's file and reads it -- except in the instant between
// the first creating the file and writing it, when the second finds it
// empty and replaces it. The first then holds a key the file does not,
// for that process's life: its draws differ from the next run's once.
// That needs two processes' first-ever renders within microseconds of
// each other on a machine with no key yet, and costs one changed value;
// a lock file to close it would cost more than it saves.
func LoadOrCreateRandomKey(path string) ([]byte, error) {
	if k, err := os.ReadFile(path); err == nil {
		switch len(k) {
		case randomKeySize:
			return k, nil
		case 0:
			// Fall through to make one; see above.
		default:
			return nil, fmt.Errorf("%s is %d bytes, not %d; it is not a template random key. "+
				"Removing it makes a new one, which changes what every template on this machine draws", path, len(k), randomKeySize)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("the template random key could not be read: %w", err)
	}
	// fileperm rather than os: on Windows a mode is not an access control
	// decision (a file's 0600 is only the read-only attribute), so os would
	// leave the key readable by every account the directory's ACL admits.
	// internal/pki makes pki_dir the same way, so restricting it here
	// changes nothing that directory was not already held to.
	if err := fileperm.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("the template random key's directory could not be made: %w", err)
	}
	k := make([]byte, randomKeySize)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	if fi, err := os.Stat(path); err == nil && fi.Size() == 0 {
		// The empty file of a crash: replace it outright.
		if err := atomicfile.Write(path, k, 0o600); err != nil {
			return nil, fmt.Errorf("the template random key could not be written: %w", err)
		}
		return k, nil
	}
	f, err := fileperm.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return LoadOrCreateRandomKey(path)
	}
	if err != nil {
		return nil, fmt.Errorf("the template random key could not be made: %w", err)
	}
	_, werr := f.Write(k)
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		return nil, fmt.Errorf("the template random key could not be written: %w", err)
	}
	return k, nil
}
