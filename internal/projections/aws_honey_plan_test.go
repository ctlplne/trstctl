// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"encoding/json"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/events"
)

func TestAWSHoneyPlacementHasClosedPendingSchema(t *testing.T) {
	plan := AWSHoneyPlan{Name: "db", Placement: "qa/db", AccountConfigID: "lab", AccountID: "123456789012", Regions: []string{"us-east-1"}, PollIntervalSeconds: 60}
	pending := DynamicSecretLeasePending{TenantEpoch: "epoch", ID: "lease", IdempotencyKey: "test", RequestBinding: "binding", Provider: "honey.aws.lab", Role: "decoy", ExpiresAt: time.Now().UTC(), HardExpiresAt: time.Now().UTC().Add(time.Hour)}
	for _, tc := range []struct {
		name    string
		version int
		plan    *AWSHoneyPlan
		allowed bool
	}{
		{"legacy", 2, nil, true}, {"legacy with new data", 2, &plan, false}, {"missing plan", 3, nil, false}, {"with plan", 3, &plan, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pending.AWSHoney = tc.plan
			raw, err := json.Marshal(pending)
			if err != nil {
				t.Fatal(err)
			}
			err = events.ValidateRegisteredEventPayload(events.Event{Type: EventDynamicSecretLeasePending, SchemaVersion: tc.version, Data: raw})
			if (err == nil) != tc.allowed {
				t.Fatalf("privacy admission differs for pending v%d: %v", tc.version, err)
			}
			if (pending.ValidateAWSHoneyPlan(tc.version) == nil) != tc.allowed {
				t.Fatalf("dispatch admission differs for pending v%d", tc.version)
			}
		})
	}
	pending.AWSHoney = &plan
	for _, change := range []func(*DynamicSecretLeasePending){
		func(p *DynamicSecretLeasePending) { p.Provider = "honey.aws.other" },
		func(p *DynamicSecretLeasePending) { p.Role = "user" },
		func(p *DynamicSecretLeasePending) { p.RequestBinding = "" },
		func(p *DynamicSecretLeasePending) { p.SealedPreparation = []byte{1} },
	} {
		other := pending
		change(&other)
		if other.ValidateAWSHoneyPlan(3) == nil {
			t.Fatal("different pending command accepted the placement")
		}
	}
}
