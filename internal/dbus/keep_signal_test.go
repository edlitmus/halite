package dbus

import (
	"bufio"
	"bytes"
	"testing"
)

// A signal the connection refuses is skipped without its body decoded,
// and the stream stays in step for the message after it. Any process on
// the bus can send a signal to the agent's name, and decoding a 128 MiB
// byte array boxed every byte (finding 129 of the 2026-12-10 audit,
// DIVERGENCE 5.946).
func TestARefusedSignalIsSkippedUndecoded(t *testing.T) {
	bytesOfZero := make([]any, 64<<10)
	for i := range bytesOfZero {
		bytesOfZero[i] = byte(0)
	}
	big, err := encode(&Message{Type: TypeSignal, Serial: 1, Path: "/x", Interface: "a.b", Member: "Spam",
		Signature: "ay", Body: []any{bytesOfZero}})
	if err != nil {
		t.Fatal(err)
	}
	wanted, err := encode(&Message{Type: TypeSignal, Serial: 2, Path: "/x", Interface: "a.b", Member: "Wanted",
		Signature: "s", Body: []any{"kept"}})
	if err != nil {
		t.Fatal(err)
	}
	c := &Conn{r: bufio.NewReader(bytes.NewReader(append(big, wanted...))),
		KeepSignal: func(m *Message) bool { return m.Member == "Wanted" }}

	m, err := c.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	if m.Member != "Spam" || m.Body != nil {
		t.Errorf("the refused signal came back as %s with %d body values, want no body", m.Member, len(m.Body))
	}
	m, err = c.ReadMessage()
	if err != nil {
		t.Fatalf("the message after a skipped body could not be read: %v", err)
	}
	if got, _ := m.Body[0].(string); m.Member != "Wanted" || got != "kept" {
		t.Errorf("the kept signal came back as %s %v", m.Member, m.Body)
	}
}
