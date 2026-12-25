package pillarstore

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"hash"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

const canary = "s3kret-canary"

func store(t *testing.T, node, key string) *Store {
	t.Helper()
	return &Store{Dir: filepath.Join(t.TempDir(), "p"), NodeID: node,
		KeyDER: func() ([]byte, error) { return []byte(key), nil }}
}

func record() Record {
	named := []string{canary}
	return Record{Pillar: json.RawMessage(`{"token":"` + canary + `"}`), Secrets: &named,
		SavedAt: time.Now().UTC().Truncate(time.Second)}
}

// The list of secrets has to survive as well as the pillar: without it a
// cached run seeds the redactor differently from a live one.
func TestARecordComesBackWithItsSecrets(t *testing.T) {
	s := store(t, "n1", "key")
	if err := s.Save("base", false, record()); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load("base", false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(got.Pillar, []byte(canary)) || got.Secrets == nil || (*got.Secrets)[0] != canary {
		t.Errorf("record did not survive: %+v", got)
	}
}

// The whole reason this package exists rather than a JSON file.
func TestNoSecretReachesTheDisk(t *testing.T) {
	s := store(t, "n1", "key")
	if err := s.Save("base", false, record()); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(s.Dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries %v, err %v", entries, err)
	}
	path := filepath.Join(s.Dir, entries[0].Name())
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(canary)) {
		t.Error("the pillar is on the disk in plaintext")
	}
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(path)
		if info.Mode().Perm() != 0o600 {
			t.Errorf("mode %o", info.Mode().Perm())
		}
	}
}

// A file opens only for the key, node and environment it was sealed for. A
// failure must be an error: an empty pillar would render states against
// nothing and report success.
func TestAFileOpensOnlyWhereItWasSealed(t *testing.T) {
	s := store(t, "n1", "key")
	if err := s.Save("base", false, record()); err != nil {
		t.Fatal(err)
	}
	other := func(node, key string) *Store {
		return &Store{Dir: s.Dir, NodeID: node, KeyDER: func() ([]byte, error) { return []byte(key), nil }}
	}
	if _, err := other("n1", "rotated").Load("base", false); err == nil {
		t.Error("opened under another key")
	}
	if _, err := other("n2", "key").Load("base", false); err == nil {
		t.Error("opened for another node")
	}
	// Renaming one environment's file over another's must not hand a run
	// the wrong environment's secrets.
	if err := os.Rename(s.path("base", false), s.path("prod", false)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load("prod", false); err == nil || errors.Is(err, ErrNone) {
		t.Errorf("a renamed file gave %v, want a failure to open", err)
	}
}

func TestAMissingOrClearedStoreIsErrNone(t *testing.T) {
	s := store(t, "n1", "key")
	if _, err := s.Load("base", false); !errors.Is(err, ErrNone) {
		t.Errorf("empty store: %v", err)
	}
	if err := s.Save("base", false, record()); err != nil {
		t.Fatal(err)
	}
	if err := s.Clear(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load("base", false); !errors.Is(err, ErrNone) {
		t.Errorf("cleared store: %v", err)
	}
}

// sealWith writes a file the way Save does, under a key derived with the given
// hash, so that a test can say which derivation made it without calling the
// code under test to do so.
func sealWith(t *testing.T, s *Store, newHash func() hash.Hash, key, env string, all bool) {
	t.Helper()
	plain, err := json.Marshal(record())
	if err != nil {
		t.Fatal(err)
	}
	derived, err := hkdf.Key(newHash, []byte(key), nil, info, 32)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(derived)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	out := aead.Seal(append([]byte(magic), nonce...), nonce, plain, s.additional(env, all))
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.path(env, all), out, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The key CNSA 1.0 wants is SHA-384. Sealing independently with it and opening
// through Load fails if the derivation goes back to sha256.New.
func TestTheKeyIsDerivedWithSHA384(t *testing.T) {
	s := store(t, "n1", "key")
	sealWith(t, s, sha512.New384, "key", "base", false)
	got, err := s.Load("base", false)
	if err != nil {
		t.Fatalf("a file sealed under an HKDF-SHA-384 key did not open: %v", err)
	}
	if !bytes.Contains(got.Pillar, []byte(canary)) {
		t.Errorf("record did not survive: %+v", got)
	}
}

// A cache written before the move to SHA-384 must not open, must not panic and
// must not hand back stale data. What Load returns for it is a failure to open,
// not ErrNone: the node logs it and carries on as though it had no copy, and
// the next successful fetch overwrites the file at the same path.
func TestACacheSealedUnderTheSHA256KeyDoesNotOpenAndIsReplacedBySave(t *testing.T) {
	s := store(t, "n1", "key")
	sealWith(t, s, sha256.New, "key", "base", false)

	got, err := s.Load("base", false)
	if err == nil || got != nil {
		t.Fatalf("an old cache opened: %+v, %v", got, err)
	}
	if errors.Is(err, ErrNone) {
		t.Errorf("an old cache gave ErrNone, which the node would not log: %v", err)
	}

	if err := s.Save("base", false, record()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load("base", false); err != nil {
		t.Errorf("a fetch after the upgrade did not restore the cache: %v", err)
	}
}
