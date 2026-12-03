// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/netsec"
)

// C0260: AD CS revocation and request decisions run certutil against a
// job-named CA host outside the Go egress guard, so they check the host
// against the relay's egress policy as a database read does.
func TestC0260ADCSWriteKindsCheckTheEgressPolicyBeforeCertutil(t *testing.T) {
	t.Cleanup(func() { relay.SetEgressPolicy(nil) })
	elsewhere, err := netsec.ParseRelayEgress([]string{"10.20.0.0/16"})
	if err != nil {
		t.Fatal(err)
	}
	for name, job := range map[string]func(*testing.T) relay.Job{
		"revoke": func(t *testing.T) relay.Job { return adcsRevokeJob(t, revokeIntent()) },
		"decide": func(t *testing.T) relay.Job { return adcsDecideJob(t, decideIntent(relay.ADCSDecisionApprove)) },
	} {
		t.Run(name, func(t *testing.T) {
			script, dir := certutilRevokeStandIn(t)
			useCertutil(t, script)
			relay.SetEgressPolicy(elsewhere)
			ch := &fakeChannel{jobs: []relay.Job{job(t)}}
			if _, err := relay.RunOnce(t.Context(), ch, nil, 1, 60); err != nil {
				t.Fatal(err)
			}
			if readStandIn(t, dir+"/argv") != "" {
				t.Fatal("certutil ran against a CA host outside the egress policy")
			}
			if len(ch.reports) != 1 || ch.reports[0].outcome != transport.JobOutcomeFailed || !strings.Contains(ch.reports[0].detail, "outside this relay's egress policy") {
				t.Fatalf("reports = %+v", ch.reports)
			}
		})
	}
}
