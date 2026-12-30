package api

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/halostat/halostat/internal/apitoken"
	"github.com/halostat/halostat/internal/eventbus"
	"github.com/halostat/halostat/internal/policy"
)

// The node an event is about is read from the tag as well as from the
// envelope, because most of SPEC 17.1's namespace names it in the tag
// and the envelope carries it only when the hub set one.
func TestTheNodeIsReadOutOfTheTag(t *testing.T) {
	cases := map[string]string{
		"halostat/node/web1.example/start":            "web1.example",
		"halostat/beacon/web1.example/diskusage/var":  "web1.example",
		"halostat/key/web1.example/accept":            "web1.example",
		"halostat/job/20260824T1/ret/web1.example":    "web1.example",
		"halostat/job/20260824T1/prog/web1.example/2": "web1.example",
		"halostat/state/20260824T1/web1.example/ok":   "web1.example",
		"halostat/mine/web1.example/update":           "web1.example",
		"halostat/job/20260824T1/new":                 "",
		"halostat/reactor/error":                      "",
		"halostat/presence/change":                    "",
		"not-a-halostat-tag":                          "",
	}
	for tag, want := range cases {
		if got := eventbus.NodeOf(&eventbus.Event{Tag: tag}); got != want {
			t.Errorf("NodeOf(tag %q) = %q, want %q", tag, got, want)
		}
	}
}

// SPEC 17.4: a caller cannot subscribe to events about nodes it may not
// see. The test is target coverage, so a role that may act on `web*`
// watches `web1` whatever the function in the event happens to be —
// otherwise an operator could act on a node and not see the result.
func TestTheStreamIsFilteredByWhatTheCallerMaySee(t *testing.T) {
	loaded, _, err := policy.Load([]byte(`
roles:
  webops:
    - target: 'web*'
      functions: ['*']
  runners-only:
    - runners: ['*']
bindings:
  - principal: 'local:ed'
    roles: ['webops']
  - principal: 'local:bot'
    roles: ['runners-only']
`), "policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	catalogued(loaded)
	s := &Server{Policy: loaded}

	web := &apitoken.Token{Principal: "local:ed", Roles: []string{"webops"}}
	bot := &apitoken.Token{Principal: "local:bot", Roles: []string{"runners-only"}}
	none := &apitoken.Token{Principal: "local:nobody"}

	cases := []struct {
		tag, node string
		web, bot  bool
	}{
		// Inside the grant, named in the tag and in the envelope.
		{"halostat/node/web1.example/start", "", true, false},
		{"halostat/beacon/web1.example/diskusage/var", "web1.example", true, false},
		// Outside it.
		{"halostat/node/db1.example/start", "", false, false},
		{"halostat/state/20260824T1/db1.example/ok", "", false, false},
		// Not about a node: anyone the policy grants anything sees it.
		{"halostat/reactor/error", "", true, true},
		// A job's creation is about the nodes it reached, and this one
		// carries none this reader can place, so it is shown to nobody
		// short of a target of `*` (issue 886; the stream test next door
		// reads real payloads).
		{"halostat/job/20260824T1/new", "", false, false},
	}
	for _, c := range cases {
		e := &eventbus.Event{Tag: c.tag, Node: c.node}
		if got := s.visible(web, e); got != c.web {
			t.Errorf("webops sees %q = %v, want %v", c.tag, got, c.web)
		}
		if got := s.visible(bot, e); got != c.bot {
			t.Errorf("a runners-only role sees %q = %v, want %v", c.tag, got, c.bot)
		}
		if s.visible(none, e) {
			t.Errorf("a principal bound to nothing sees %q", c.tag)
		}
	}
}

// A role that grants only runners names no target, so it says nothing
// about which nodes may be watched — and must not therefore be read as
// granting all of them.
func TestARunnerGrantDoesNotMakeEveryNodeVisible(t *testing.T) {
	loaded, _, err := policy.Load([]byte(`
roles:
  runners-only:
    - runners: ['*']
bindings:
  - principal: 'local:bot'
    roles: ['runners-only']
`), "policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	catalogued(loaded)
	if loaded.VisibleNode([]string{"runners-only"}, "web1.example") {
		t.Error("a runner grant made a node visible")
	}
	if !loaded.HasAnyRule([]string{"runners-only"}) {
		t.Error("a runner grant is no rule at all")
	}
}

// A role whose only rule is `act_for` grants nothing but the right to
// name an operator, so it must not see the events that name no node.
// HasAnyRule counted any rule, and such a token saw every job, key and
// reactor event (issue 649).
func TestAnActForOnlyRoleSeesNoNodelessEvents(t *testing.T) {
	loaded, _, err := policy.Load([]byte(`
roles:
  delegate:
    - act_for: ['local:*']
  watcher:
    - runners: ['jobs.*']
bindings:
  - principal: 'cert:CN=api'
    roles: ['delegate']
`), "policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	catalogued(loaded)
	if loaded.HasAnyRule([]string{"delegate"}) {
		t.Error("a role that holds only act_for counts as granting something")
	}
	if !loaded.HasAnyRule([]string{"delegate", "watcher"}) {
		t.Error("an act_for role beside a real grant hides the real grant")
	}
	s := &Server{Policy: loaded}
	token := &apitoken.Token{Principal: "local:delegate", Roles: []string{"delegate"}}
	for _, tag := range []string{"halostat/job/20260824T1/new", "halostat/reactor/error"} {
		if s.visible(token, &eventbus.Event{Tag: tag}) {
			t.Errorf("an act_for-only token sees %q", tag)
		}
	}
}

// A WebSocket upgrade has to survive every wrapper the server puts
// around a handler.
//
// This is a lab finding: the access-log wrapper hid the connection's
// hijacker, so `/v1/ws/events` answered "this connection cannot be
// upgraded" for every caller while the endpoint's own tests — which
// called the handler directly — stayed green. The test therefore dials
// the assembled server and speaks the protocol.
func TestTheWebSocketUpgradeSurvivesTheMiddleware(t *testing.T) {
	l, hub := executeLab(t, `
roles:
  operator:
    - target: '*'
      functions: ['*']
      runners: ['*']
bindings:
  - principal: 'local:ed'
    roles: ['operator']
`)
	hub.eventLines = []string{`{"_tag":"halostat/job/20260824T1/new","_offset":"1:1"}`}
	token := l.login(t, "ed", "hunter2").Token

	conn, err := net.Dial("tcp", strings.TrimPrefix(l.http.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	key := base64.StdEncoding.EncodeToString(make([]byte, 16))
	fmt.Fprintf(conn, "GET /v1/ws/events HTTP/1.1\r\nHost: %s\r\n"+
		"Upgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n"+
		"Authorization: Bearer %s\r\n\r\n",
		"127.0.0.1", key, token)

	reader := bufio.NewReader(conn)
	status, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	if !strings.Contains(status, "101") {
		rest, _ := io.ReadAll(reader)
		t.Fatalf("the upgrade answered %q: %s", strings.TrimSpace(status), rest)
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(line) == "" {
			break
		}
	}

	// One unmasked text frame from the server, short enough that the
	// length is the second byte.
	header := make([]byte, 2)
	if _, err := io.ReadFull(reader, header); err != nil {
		t.Fatalf("no frame: %v", err)
	}
	if header[0]&0x0F != 0x1 {
		t.Fatalf("the first frame is opcode %d, not text", header[0]&0x0F)
	}
	payload := make([]byte, int(header[1]&0x7F))
	if _, err := io.ReadFull(reader, payload); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(payload), "halostat/job/20260824T1/new") {
		t.Errorf("the frame carries %s", payload)
	}
}
