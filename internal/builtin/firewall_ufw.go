package builtin

import (
	"fmt"
	"strings"

	"github.com/halostat/halostat/internal/exec"
)

// ufwProvider manages Ubuntu's ufw, and is SPEC 15.3's `ufw`.
//
// Two decisions worth stating, because both are about ufw rather than
// about this build.
//
// **Convergence is asked of ufw, not computed from its listing.** `ufw
// status` is written for a person: it aligns columns, prints `Anywhere`
// for an unset address, duplicates every rule for v6, and renders an
// application profile by name rather than by the ports it stands for.
// Reimplementing ufw's own matching against that text would be a second
// implementation of the part that decides whether a rule already exists,
// and the two would disagree eventually. ufw is already idempotent and
// says which it did — "Skipping adding existing rule" — so the question
// is put to it.
//
// **`--dry-run` is what makes test mode real.** ufw takes it and reports
// what it would do without doing it, which is exactly what a state in
// test mode needs and is rarer than it should be among the tools this
// project drives. It means `test=True` here is ufw's own answer rather
// than a prediction this build made on its behalf.
type ufwProvider struct{}

func (ufwProvider) Name() string { return "ufw" }

func (ufwProvider) Available(c *exec.Context) bool { return c.Which("ufw") != "" }

// Status parses `ufw status verbose`.
//
//	Status: active
//	Logging: on (low)
//	Default: deny (incoming), allow (outgoing), disabled (routed)
func (ufwProvider) Status(c *exec.Context) (firewallStatus, error) {
	res, err := c.Run(exec.Command{
		Argv:           []string{"ufw", "status", "verbose"},
		IgnoreExitCode: true,
	})
	if err != nil {
		return firewallStatus{}, err
	}
	if res.Code != 0 {
		return firewallStatus{}, fmt.Errorf("%s", firstLine(res.Stderr+res.Stdout))
	}
	return parseUFWStatus(res.Stdout), nil
}

func parseUFWStatus(stdout string) firewallStatus {
	st := firewallStatus{Defaults: map[string]string{}}
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		switch {
		case strings.HasPrefix(line, "Status:"):
			st.Enabled = strings.TrimSpace(strings.TrimPrefix(line, "Status:")) == "active"
		case strings.HasPrefix(line, "Default:"):
			// `deny (incoming), allow (outgoing), disabled (routed)`
			for _, part := range strings.Split(strings.TrimPrefix(line, "Default:"), ",") {
				part = strings.TrimSpace(part)
				policy, rest, ok := strings.Cut(part, " ")
				if !ok {
					continue
				}
				direction := strings.Trim(strings.TrimSpace(rest), "()")
				if direction != "" {
					st.Defaults[direction] = policy
				}
			}
		}
	}
	return st
}

func (ufwProvider) SetEnabled(c *exec.Context, on bool) error {
	verb := "disable"
	if on {
		verb = "enable"
	}
	// --force, because `ufw enable` prompts about disrupting existing
	// ssh connections and there is nobody at the terminal to answer. The
	// prompt is a real warning and it is worth repeating where an
	// operator will see it: enabling a firewall whose rules do not admit
	// ssh will lock this node out, which is why `firewall.enabled` sets
	// the defaults before it turns anything on.
	res, err := c.Run(exec.Command{
		Argv:           []string{"ufw", "--force", verb},
		IgnoreExitCode: true,
	})
	if err != nil {
		return err
	}
	if res.Code != 0 {
		return fmt.Errorf("%s", firstLine(res.Stderr+res.Stdout))
	}
	return nil
}

func (ufwProvider) SetDefault(c *exec.Context, direction, policy string) error {
	res, err := c.Run(exec.Command{
		Argv:           []string{"ufw", "default", policy, direction},
		IgnoreExitCode: true,
	})
	if err != nil {
		return err
	}
	if res.Code != 0 {
		return fmt.Errorf("%s", firstLine(res.Stderr+res.Stdout))
	}
	return nil
}

func (ufwProvider) Reload(c *exec.Context) error {
	res, err := c.Run(exec.Command{Argv: []string{"ufw", "reload"}, IgnoreExitCode: true})
	if err != nil {
		return err
	}
	if res.Code != 0 {
		return fmt.Errorf("%s", firstLine(res.Stderr+res.Stdout))
	}
	return nil
}

func (p ufwProvider) Apply(c *exec.Context, r firewallRule, remove, dryRun bool) (bool, error) {
	// A dry-run delete cannot be read from ufw's own words -- see
	// ufwRuleAdded -- so it is answered from the list of rules ufw holds.
	if dryRun && remove {
		return ufwRuleAdded(c, r)
	}
	argv := []string{"ufw"}
	if dryRun {
		argv = append(argv, "--dry-run")
	}
	if remove {
		argv = append(argv, "delete")
	}
	argv = append(argv, ufwRuleArgs(r)...)

	res, err := c.Run(exec.Command{Argv: argv, IgnoreExitCode: true})
	if err != nil {
		return false, err
	}
	if res.Code != 0 {
		return false, fmt.Errorf("%s: %s", strings.Join(argv, " "), firstLine(res.Stderr+res.Stdout))
	}
	return ufwChanged(res.Stdout + res.Stderr), nil
}

// ufwRuleAdded reports whether ufw holds this rule, from `ufw show added`.
//
// # Why not the dry run, and why not "Rules updated"
//
// `firewallRuleState` asks the provider to dry-run the operation, which is
// right for an add -- `ufw --dry-run allow P` says "Skipping adding existing
// rule" when there is nothing to do, and that is the whole answer. For a
// **delete** the dry run says none of the phrases `ufwChanged` looks for: it
// prints the ruleset that would result. So the negative reading returned
// "changed" every time and `firewall.absent` reported a removal on every run,
// for ever, against a rule already gone.
//
// The first repair read "Rules updated" out of that dump as the signal, on one
// observation of it appearing for a rule that was there and not for one that
// was not. **That was wrong**: a second capture, on a ufw that had had a rule
// added and removed, printed "Rules updated" for an absent rule too. One
// observation of a message is not a rule about when it appears, and the
// conformance case failed identically after the "fix" -- which is the only
// reason the mistake did not ship.
//
// So the question is asked of something that answers it directly. `ufw show
// added` lists the rules ufw holds, active or not, as the commands that added
// them:
//
//	Added user rules (see 'ufw status' for running firewall):
//	ufw allow 65010/tcp
//
// and `(None)` when there are none. The comparison is that line against the
// argv this provider would use -- ufw's own recorded spelling against ours,
// not a reimplementation of ufw's rule matching, which is what the comment on
// `firewallRuleState` warns against.
//
// # The limit, stated
//
// The match is exact, so it recognises the spelling `ufwRuleArgs` produces --
// which is the only spelling halostat ever adds. A rule an operator added by
// hand in another form will not match, and `firewall.absent` will then attempt
// the delete rather than predict it. That is the safe direction: a real delete
// reads its own output correctly, so the outcome is right and only the dry
// run's prediction is pessimistic.
func ufwRuleAdded(c *exec.Context, r firewallRule) (bool, error) {
	res, err := c.Run(exec.Command{
		Argv:           []string{"ufw", "show", "added"},
		IgnoreExitCode: true,
	})
	if err != nil {
		return false, err
	}
	if res.Code != 0 {
		return false, fmt.Errorf("ufw show added: %s", firstLine(res.Stderr+res.Stdout))
	}
	return ufwAddedListHas(res.Stdout, r), nil
}

// ufwAddedListHas reads the listing, split out so the parsing can be tested
// against captured output without a ufw to run.
func ufwAddedListHas(out string, r firewallRule) bool {
	want := "ufw " + strings.Join(ufwRuleArgs(r), " ")
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == want {
			return true
		}
	}
	return false
}

// ufwChanged reads whether ufw did anything.
//
// ufw prints "Skipping adding existing rule" when the rule is already
// there and "Could not delete non-existent rule" when it is already
// gone. Both are successes with a zero exit — the state asked for is the
// state that holds — and both mean nothing changed.
//
// # One line per address family, and they can disagree
//
// A rule with no address is added for IPv4 and IPv6 both, and ufw prints
// one line for each: the v4 answer, then the v6 one with " (v6)" after
// it (`frontend.py`, `set_rule`, in ufw 0.36.2 as Ubuntu 24.04 ships it:
// `tmp + "\n" + backend.set_rule(r)`). The two are decided separately,
// so a v4 rule that is there and a v6 twin that is not prints
//
//	Skipping adding existing rule
//	Rule added (v6)
//
// This read "Skipping" anywhere in the output as "nothing changed", so
// that run reported no change while it added a rule (issue 321, section
// 5). So a line saying something changed now wins over a line saying
// something was skipped. The change lines are the five `backend_
// iptables.py` writes on the path past the skips: "Rules updated" (rules
// written, firewall inactive or a dry run), "Rule added", "Rule
// inserted", "Rule updated" and "Rule deleted". Output with neither kind
// of line reads as changed, as before, because an answer this cannot
// read is not evidence that nothing happened. DIVERGENCE 5.416.
func ufwChanged(out string) bool {
	skipped := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		for _, changed := range []string{"Rules updated", "Rule added", "Rule inserted", "Rule updated", "Rule deleted"} {
			if strings.HasPrefix(line, changed) {
				return true
			}
		}
		for _, unchanged := range []string{
			"Skipping adding existing rule",
			"Skipping inserting existing rule",
			"Could not delete non-existent rule",
		} {
			if strings.HasPrefix(line, unchanged) {
				skipped = true
			}
		}
	}
	return !skipped
}

// ufwRuleArgs renders a rule as ufw's own grammar.
//
// ufw takes two forms and the simple one is not a prefix of the full
// one: `ufw allow 22/tcp`, and `ufw allow from 10.0.0.0/8 to any port 22
// proto tcp`. Mixing them produces a rule ufw parses as something else,
// so this picks one on whether an address is involved.
func ufwRuleArgs(r firewallRule) []string {
	argv := []string{r.Action}
	if r.Direction == "out" {
		argv = append(argv, "out")
	}

	if r.From == "" && r.To == "" {
		// The short form. A protocol without a port is not expressible
		// here — `ufw allow tcp` is not a rule — so it goes the long
		// way round, which is what the caller gets for asking.
		if r.Protocol != "" && r.Port != "" {
			argv = append(argv, r.Port+"/"+r.Protocol)
		} else if r.Port != "" {
			argv = append(argv, r.Port)
		}
		return appendUFWComment(argv, r)
	}

	// The full form. `any` is ufw's word for "unspecified", and it has
	// to be written: omitting the clause changes what the rule means.
	from := r.From
	if from == "" {
		from = "any"
	}
	to := r.To
	if to == "" {
		to = "any"
	}
	argv = append(argv, "from", from, "to", to)
	if r.Port != "" {
		argv = append(argv, "port", r.Port)
	}
	if r.Protocol != "" {
		argv = append(argv, "proto", r.Protocol)
	}
	return appendUFWComment(argv, r)
}

func appendUFWComment(argv []string, r firewallRule) []string {
	if r.Comment == "" {
		return argv
	}
	return append(argv, "comment", r.Comment)
}
