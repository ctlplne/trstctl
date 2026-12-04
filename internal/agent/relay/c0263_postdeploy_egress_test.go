// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"testing"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
	"trstctl.com/trstctl/internal/netsec"
)

// C0263: the post-deploy probe follows the agent's egress policy, so a
// verify_address outside the allowlist or in the always-refused metadata range
// is never dialed.
func TestC0263PostDeployVerificationFollowsEgressPolicy(t *testing.T) {
	served, err := tlsprobe.NewServingTestServer("c0263.example.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(served.Close)
	t.Cleanup(func() { SetEgressPolicy(nil) })
	material := Material{"credential.cert_pem": served.LeafPEM}
	run := func(address string) (string, string) {
		outcome, detail, _ := postDeployVerification(t.Context(), DeployIntent{
			Connector: "nginx", VerifyAddress: address, VerifyServerName: "c0263.example.test",
		}, material)
		return outcome, detail
	}
	if outcome, detail := run("169.254.169.254:443"); outcome != transport.OutcomeVerifyFailed || detail == "" {
		t.Fatalf("metadata address was probed: %q %q", outcome, detail)
	}
	elsewhere, err := netsec.ParseRelayEgress([]string{"10.20.0.0/16"})
	if err != nil {
		t.Fatal(err)
	}
	SetEgressPolicy(elsewhere)
	if outcome, _ := run(served.Addr); outcome != transport.OutcomeVerifyFailed {
		t.Fatalf("unlisted address was probed: %q", outcome)
	}
}
