// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"encoding/json"
	"testing"

	"trstctl.com/trstctl/internal/orderedrollout"
)

// A load balancer can hold the certificate under another name than the destination has. Every
// step of an ordered rollout works on that object, as an ordinary renewal does.
func TestAStepWorksOnTheObjectThatTheSettingsName(t *testing.T) {
	for config, want := range map[string]string{
		`{"endpoint":"https://lb.example.com","object":"payroll-certkey"}`: "payroll-certkey",
		`{"endpoint":"https://lb.example.com"}`:                            "lb/edge",
	} {
		d := &serverDestination{target: orderedrollout.JobTarget{Connector: "netscaler", TargetName: "lb/edge", Config: json.RawMessage(config)}}
		if got := d.intent("").Target; got != want || d.object() != want {
			t.Errorf("%s: the step changes %q and goes back at %q, want %q", config, got, d.object(), want)
		}
	}
}
