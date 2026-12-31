package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/halostat/halostat/internal/cli"
	"github.com/halostat/halostat/internal/eventbus"
	"github.com/halostat/halostat/internal/transport"
)

var eventUsage = `halostat-hub event — the event bus (SPEC section 17)

  event listen [--tag <glob>]...   stream the bus as NDJSON
  event tags                       the tag namespace this build fires

event flags:
  --tag <glob>         a tag to follow, repeatable as a comma list;
                       default everything. ** matches any depth.
  --from <position>    latest (default), earliest, or an offset
  --limit <n>          how many past records to read at a time, default 200
  --once               read what is there and stop, rather than following
`

func runEvent(args *cli.Args) int {
	// Asked for, help is an answer and exits 0, as `keys help` and
	// `jobs help` do. Bare, it is a command line with no command in it,
	// which is a usage error: cli.ExitUsage, not the 2 this used to exit
	// for both, which a state run means as "converged".
	if len(args.Positional) == 0 {
		fmt.Fprint(os.Stderr, eventUsage)
		return cli.ExitUsage
	}
	if args.Positional[0] == "help" {
		fmt.Print(eventUsage)
		return 0
	}
	switch args.Positional[0] {
	case "tags":
		// The namespace, so that a reactor author does not have to
		// read the specification to find out what fires.
		for _, row := range [][2]string{
			{"halostat/job/<jid>/new", "a job is published"},
			{"halostat/job/<jid>/ret/<node>", "a return arrives"},
			{"halostat/state/<jid>/<node>/<result>", "a state run completes"},
			{"halostat/node/<node>/start", "a node connects"},
			{"halostat/node/<node>/stop", "a node disconnects"},
			{"halostat/node/<node>/enroll/<state>", "an enrollment changes state"},
			{"halostat/node/<node>/...", "anything a node sends with `halostat-node event send`"},
			{"halostat/key/<node>/<action>", "a key lifecycle action"},
			{"halostat/presence/change", "the connected set changes"},
			{"halostat/error/...", "a structured error worth reacting to"},
		} {
			fmt.Printf("%-38s %s\n", row[0], row[1])
		}
		return 0

	case "listen":
		client := operatorClient(args)
		var tags []string
		if v := args.Flag("tag", ""); v != "" && v != "true" {
			tags = strings.Split(v, ",")
		}
		limit := cli.IntFlag(args, "limit", 200, 1)
		from := args.Flag("from", eventbus.Latest)

		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		// Written through as it arrived. The bus is the schema, and
		// re-encoding it here would be a second place for the shape to
		// drift.
		print := func(raw json.RawMessage) error {
			fmt.Println(string(raw))
			return nil
		}
		var err error
		if args.Bool("once", false) {
			err = client.FollowEvents(ctx, tags, from, false, limit, print)
		} else {
			err = followEvents(ctx, client, tags, from, limit, print)
		}
		if err != nil && ctx.Err() == nil {
			cli.Fatalf("%v", err)
		}
		return 0
	}
	fmt.Fprintf(os.Stderr, "halostat-hub event: unknown subcommand %q\n\n%s", args.Positional[0], eventUsage)
	return cli.ExitUsage
}

// listenRetryEvery is a var so that a test need not wait it out.
var listenRetryEvery = 2 * time.Second

// followEvents follows the bus until ctx ends, resuming where it was
// whenever the hub goes away: a followed stream has no end of its own, so
// one that ends was cut. It gives up only on a hub that never answered, or
// one that answers and refuses. What it says goes to stderr; stdout is the
// events.
func followEvents(ctx context.Context, client *transport.Client, tags []string, from string, limit int,
	onEvent func(json.RawMessage) error) error {
	opened, away := false, false
	for {
		err := client.FollowEventsOpened(ctx, tags, from, true, limit,
			func(start string) {
				if away {
					fmt.Fprintln(os.Stderr, "halostat-hub: the hub is back")
				}
				opened, away = true, false
				if start != "" {
					from = start
				}
			},
			func(raw json.RawMessage) error {
				var event eventbus.Event
				if json.Unmarshal(raw, &event) == nil && event.Offset != "" {
					from = event.Offset
				}
				return onEvent(raw)
			})
		if ctx.Err() != nil {
			return nil
		}
		if err != nil && (!opened || !transport.Unreachable(err)) {
			return err
		}
		if !away {
			fmt.Fprintf(os.Stderr, "halostat-hub: the event stream was cut; waiting for the hub, to resume from %s\n", from)
			away = true
		}
		select {
		case <-time.After(listenRetryEvery):
		case <-ctx.Done():
			return nil
		}
	}
}
