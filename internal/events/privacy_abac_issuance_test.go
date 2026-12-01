// SPDX-License-Identifier: BUSL-1.1

package events

import "testing"

func TestABACIssuanceDecisionRetainsClosedAuditShape(t *testing.T) {
	const kind = "policy.abac.decision"
	const version = DefaultSchemaVersion
	for _, payload := range []string{
		`{"permission":"certs:issue","action":"issue","actor":"issuer-1","subject":"edge.example.test","profile":"web","issuer":"ca-1","project":"platform","deny":false}`,
		`{"permission":"certs:issue","deny":true}`,
	} {
		if err := validateRegisteredPrivacyEventPayload([]byte(payload), kind, version); err != nil {
			t.Fatalf("ABAC decision audit shape refused: %v", err)
		}
	}
	if err := validateRegisteredPrivacyEventPayload([]byte(`{"permission":"certs:issue","deny":false,"extra":"unclassified"}`), kind, version); err == nil {
		t.Fatal("ABAC decision audit shape accepted an undeclared field")
	}
}
