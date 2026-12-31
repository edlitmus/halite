// Command echoext is an extension used by the bridge's tests.
//
// It is a real executable rather than a mock of the protocol, because
// the property worth testing is that a separate process and this host
// understand each other — which a mock cannot establish.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"time"

	"github.com/halostat/halostat/ext"
)

func main() {
	// A child started by the `spawn` function, which exists so a test
	// can see whether a process limit is enforced. It does nothing but
	// stay alive long enough to be counted.
	if len(os.Args) > 1 && os.Args[1] == "--halostat-idle" {
		time.Sleep(30 * time.Second)
		return
	}

	// Refuse before reading the greeting, as an extension does when it
	// dislikes its configuration. The host's write may then meet a
	// closed pipe, which is the case under test.
	if reason := os.Getenv("ECHOEXT_REFUSE"); reason != "" {
		fmt.Fprintln(os.Stderr, "echoext:", reason)
		os.Exit(1)
	}

	// The limits the host asked for, applied to this process.
	ext.Confine()

	e := &ext.Extension{
		Name:     "echo",
		Version:  "1.0.0",
		Kind:     ext.KindModule,
		Declares: declaresFromEnv(),
		Functions: []ext.Signature{{
			Module: "echo", Function: "say", Doc: "Return what it was given.",
			Params: []ext.Param{
				{Name: "message", Type: ext.TypeString, Required: true, Doc: "What to say back."},
			},
		}},
		Handler: handle,
	}
	if err := e.Serve(); err != nil {
		fmt.Fprintln(os.Stderr, "echoext:", err)
		os.Exit(1)
	}
}

func declaresFromEnv() []string {
	if os.Getenv("ECHOEXT_DECLARES") == "" {
		return nil
	}
	return []string{os.Getenv("ECHOEXT_DECLARES")}
}

func handle(call ext.Call) (any, error) {
	switch call.Function {
	case "say":
		var kwargs map[string]any
		_ = json.Unmarshal(call.Kwargs, &kwargs)
		return map[string]any{
			"said":    kwargs["message"],
			"node_id": call.Context.NodeID,
			"test":    call.Context.Test,
		}, nil

	case "stream":
		call.Log("info", "starting")
		call.Progress(1, 2, "half")
		call.Event("halostat/ext/echo", map[string]any{"seen": true})
		call.Log("warn", "nearly done")
		return "streamed", nil

	case "fail":
		return nil, fmt.Errorf("this function always fails")

	case "panic":
		panic("this function always panics")

	case "sleep":
		var kwargs map[string]any
		_ = json.Unmarshal(call.Kwargs, &kwargs)
		seconds, _ := kwargs["seconds"].(float64)
		time.Sleep(time.Duration(seconds * float64(time.Second)))
		return "awake", nil

	case "environment":
		return map[string]any{
			"vars":           os.Environ(),
			"network_denied": ext.NetworkDenied(),
		}, nil

	case "limits":
		return map[string]any{"nofile": readLimit()}, nil

	case "identity":
		// Who it runs as and where, and whether it may write there: what
		// an extension confined to extension_user needs (DIVERGENCE 5.862).
		wd, _ := os.Getwd()
		werr := os.WriteFile("identity-probe", []byte("written\n"), 0o600)
		return map[string]any{"uid": os.Getuid(), "cwd": wd, "wrote": werr == nil}, nil

	case "spawn":
		// Starts children until one is refused, so a test can see
		// whether a process limit the host set is actually enforced.
		// Only a mechanism the host applies to the child — a job
		// object — can hold this; nothing in this process cooperates.
		var kwargs map[string]any
		_ = json.Unmarshal(call.Kwargs, &kwargs)
		want, _ := kwargs["count"].(float64)
		started := 0
		var procs []*exec.Cmd
		defer func() {
			for _, p := range procs {
				if p.Process != nil {
					_ = p.Process.Kill()
					_, _ = p.Process.Wait()
				}
			}
		}()
		firstErr := ""
		for i := 0; i < int(want); i++ {
			self, err := os.Executable()
			if err != nil {
				firstErr = err.Error()
				break
			}
			p := exec.Command(self, "--halostat-idle")
			if err := p.Start(); err != nil {
				firstErr = err.Error()
				break
			}
			procs = append(procs, p)
			started++
		}
		return map[string]any{"started": started, "error": firstErr}, nil

	case "orphan":
		// Starts one child and leaves it running, for the test that the
		// host's kill reaches what the extension started.
		self, err := os.Executable()
		if err != nil {
			return nil, err
		}
		child := exec.Command(self, "--halostat-idle")
		if err := child.Start(); err != nil {
			return nil, err
		}
		return map[string]any{"pid": child.Process.Pid}, nil

	case "garbage":
		// Writes something that is not a frame, to prove the host
		// treats a protocol violation as fatal to the process.
		os.Stdout.WriteString("this is not a frame")
		time.Sleep(5 * time.Second)
		return nil, nil

	case "exit":
		os.Exit(3)

	// Dies the way a real extension does: says why on stderr, then
	// exits. The shipped aws_secrets_manager has exactly two failure
	// paths and both are this shape, so the host's error has to carry
	// the reason or the reason is lost.
	case "die":
		fmt.Fprintln(os.Stderr, "echo: the reason this extension could not continue")
		os.Exit(1)

	// The same death with the two pipes deliberately out of order:
	// stdout closes first, so the host sees EOF and starts building its
	// error, and the reason is written only afterwards. A real
	// extension does not do this on purpose -- but the scheduler can
	// produce the same order at any time, and did on CI. A host that
	// reads its stderr tail without waiting for the drain gets an empty
	// one here every time.
	// Dies the way the extpillar flake dies: the reason first, then a
	// goroutine dump long enough to push it out of any tail. The
	// filler is shaped like the real thing -- parked goroutines that
	// are true and say nothing -- because a host keeping only the last
	// lines of this reports those and not the fatal.
	case "die-with-a-dump":
		fmt.Fprintln(os.Stderr, "fatal error: the reason this extension could not continue")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "goroutine 1 [running]:")
		fmt.Fprintln(os.Stderr, "main.handle(...)")
		fmt.Fprintln(os.Stderr, "\t/build/echoext/main.go:1")
		for i := 0; i < 200; i++ {
			fmt.Fprintf(os.Stderr, "goroutine %d [select]:\n", i+10)
			fmt.Fprintln(os.Stderr, "net/http.(*persistConn).writeLoop()")
		}
		fmt.Fprintln(os.Stderr, "created by net/http.(*Transport).dialConn")
		os.Exit(2)

	case "die-after-stdout":
		os.Stdout.Close()
		time.Sleep(100 * time.Millisecond)
		fmt.Fprintln(os.Stderr, "echo: the reason this extension could not continue")
		os.Exit(1)
	}
	return nil, fmt.Errorf("echo has no function %q", call.Function)
}

// readLimit reports the open-file limit this process is running under,
// so a test can see whether Confine took effect.
func readLimit() string {
	return strconv.FormatUint(currentNoFile(), 10)
}
