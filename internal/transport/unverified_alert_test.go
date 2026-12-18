package transport

import (
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// alertAfterHello stands where the hub should be and answers a
// ClientHello with a plaintext fatal `bad certificate` alert, as an
// on-path party or anything answering at the hub's address can: no key,
// no certificate, one packet.
func alertAfterHello(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				var header [5]byte
				if _, err := io.ReadFull(c, header[:]); err != nil {
					return
				}
				body := make([]byte, int(header[3])<<8|int(header[4]))
				if _, err := io.ReadFull(c, body); err != nil {
					return
				}
				// Record type alert, TLS 1.2 record version, length 2,
				// level fatal, description bad_certificate (42).
				_, _ = c.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x2a})
			}()
		}
	}()
	return "https://" + ln.Addr().String()
}

// An alert from a peer that never proved it was the hub is not the hub's
// answer. It made a node exit for good -- CertificateRefused -- and drop
// its last good pillar -- Rejected -- on one spoofed packet (finding 92 of
// the 2026-12-10 audit). It is an outage now: the node retries, and runs
// on what it has. The hub's own refusal, after it has proved itself, is
// still a refusal: TestOnlyARevokedOrUnacceptableCertificateIsRefusedForGood.
func TestAnAlertFromAPeerThatNeverVerifiedIsAnOutageNotARefusal(t *testing.T) {
	hub := newFixture(t, http.HandlerFunc(echoIdentity))
	cert, _ := hub.enrolledPair(t, "spoofed.example")
	err := getWith(ClientConfig(cert, Roots{hub.ca.Cert}, "localhost"), alertAfterHello(t))
	if err == nil {
		t.Fatal("the request succeeded")
	}
	if CertificateRefused(err) {
		t.Errorf("an unverified peer's alert made the node exit: %v", err)
	}
	if Rejected(err) {
		t.Errorf("an unverified peer's alert would drop the cached pillar: %v", err)
	}
	if !Unreachable(err) {
		t.Errorf("an unverified peer's alert is not treated as an outage: %v", err)
	}
}
