package beacon

import "testing"

// Salt's `emitatstartup` defaults to True, and with `onchangeonly` the
// first reading is reported as a change from nothing. `emitatstartup:
// False` makes that first reading the baseline instead. It was accepted
// and ignored (issue 1314, DIVERGENCE 5.1014).
func TestEmitAtStartupFalseMakesTheFirstReadingTheBaseline(t *testing.T) {
	quiet := parseConfig(t, `
beacons:
  watched:
    - onchangeonly: True
    - emitatstartup: False
`)[0]

	n := newRunningNode(t, true)
	n.in.QuietAtStartup = quiet.QuietAtStartup
	wantFired(t, "the first reading", n.poll(), 0)
	wantFired(t, "an unchanged second reading", n.poll(), 0)
	n.edit("by hand")
	wantFired(t, "an edit after the first reading", n.poll(), 1)
}

// Left out, or set True, the first reading is reported, as in Salt.
func TestEmitAtStartupUnsetOrTrueReportsTheFirstReading(t *testing.T) {
	for name, src := range map[string]string{
		"unset": "beacons:\n  watched:\n    - onchangeonly: True\n",
		"true":  "beacons:\n  watched:\n    - onchangeonly: True\n    - emitatstartup: True\n",
	} {
		t.Run(name, func(t *testing.T) {
			n := newRunningNode(t, true)
			n.in.QuietAtStartup = parseConfig(t, src)[0].QuietAtStartup
			wantFired(t, "the first reading", n.poll(), 1)
			wantFired(t, "an unchanged second reading", n.poll(), 0)
		})
	}
}
