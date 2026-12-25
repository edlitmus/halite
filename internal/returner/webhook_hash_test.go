package returner

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// Both digests were computed with Python's hmac module over
// "2026-12-25T10:00:00Z" + "." + body, and the first was also what Sign
// returned before returner_webhook_hash existed. Neither came from the
// code under test.
const (
	vectorSecret = "s3cret"
	vectorStamp  = "2026-12-25T10:00:00Z"
	vectorSHA256 = "e3146b739bf09ffcd7df8bae27be20eecb3826c6ad8687d2dcfe26be36e38329"
	vectorSHA384 = "bd506ececae9f2b6204755f06088c2ea0eb98c38f1de44d7c5b441e5a04eda46ed1a1614b064b65001b9e7348ad04e57"
)

var vectorBody = []byte(`{"jid":"1"}`)

func TestTheDefaultSignatureIsTheBareSHA256ItAlwaysWas(t *testing.T) {
	if got := Sign(vectorSecret, vectorStamp, vectorBody); got != vectorSHA256 {
		t.Errorf("Sign = %s, want the pre-existing %s", got, vectorSHA256)
	}
	for _, hashName := range []string{"", HashSHA256} {
		got, err := SignatureValue(hashName, vectorSecret, vectorStamp, vectorBody)
		if err != nil {
			t.Fatalf("hash %q: %v", hashName, err)
		}
		if got != vectorSHA256 {
			t.Errorf("hash %q put %s on the wire, want the bare %s", hashName, got, vectorSHA256)
		}
	}
}

func TestSHA384IsAnHMACSHA384AReceiverVerifiesWithCryptoHMAC(t *testing.T) {
	got, err := SignatureValue(HashSHA384, vectorSecret, vectorStamp, vectorBody)
	if err != nil {
		t.Fatal(err)
	}

	mac := hmac.New(sha512.New384, []byte(vectorSecret))
	mac.Write([]byte(vectorStamp + "." + string(vectorBody)))
	independent := hex.EncodeToString(mac.Sum(nil))

	if independent != vectorSHA384 {
		t.Fatalf("the pinned vector is not what crypto/hmac computes: %s", independent)
	}
	if want := "sha384=" + independent; got != want {
		t.Errorf("SignatureValue = %s, want %s", got, want)
	}
}

func TestAnUnknownWebhookHashIsRefusedNamingTheKeyAndTheChoices(t *testing.T) {
	for _, bad := range []string{"md5", "SHA384", "sha512", "sha384 "} {
		_, err := New("webhook", Options{
			URL: "https://receiver.example/", Secret: vectorSecret, StateDir: t.TempDir(), Hash: bad,
		})
		if err == nil {
			t.Errorf("hash %q was accepted", bad)
			continue
		}
		for _, mention := range []string{"returner_webhook_hash", "sha256", "sha384"} {
			if !strings.Contains(err.Error(), mention) {
				t.Errorf("hash %q: error %q does not mention %q", bad, err, mention)
			}
		}
	}
}

func TestTheWebhookPutsTheConfiguredHashOnTheWire(t *testing.T) {
	cases := []struct {
		name, hash, prefix string
	}{
		{"unset keeps the bare hex", "", ""},
		{"sha256 keeps the bare hex", HashSHA256, ""},
		{"sha384 is prefixed", HashSHA384, "sha384="},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var mu sync.Mutex
			var stamp, signature string
			var body []byte
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				mu.Lock()
				stamp, signature, body = r.Header.Get(TimestampHeader), r.Header.Get(SignatureHeader), raw
				mu.Unlock()
			}))
			defer server.Close()

			built, err := New("webhook", Options{
				URL: server.URL, Secret: vectorSecret, StateDir: t.TempDir(), Hash: c.hash,
			})
			if err != nil {
				t.Fatal(err)
			}
			r := built.(*webhookReturner)
			r.client = server.Client()
			r.client.Timeout = 10 * time.Second
			if err := r.Return(context.Background(), aReturn("20261225T1", "web1", true)); err != nil {
				t.Fatal(err)
			}

			mu.Lock()
			defer mu.Unlock()
			newHash := sha256.New
			if c.hash == HashSHA384 {
				newHash = sha512.New384
			}
			mac := hmac.New(newHash, []byte(vectorSecret))
			mac.Write([]byte(stamp + "." + string(body)))
			if want := c.prefix + hex.EncodeToString(mac.Sum(nil)); signature != want {
				t.Errorf("sent %q, want %q", signature, want)
			}
		})
	}
}
