// SPDX-License-Identifier: BUSL-1.1

package eventpolicy_test

import (
	"bytes"
	"testing"

	"trstctl.com/trstctl/internal/agentid/delegation"
	_ "trstctl.com/trstctl/internal/agentid/delegation/eventpolicy"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
)

// A subject erasure rewrites the revocation directive under the policy this
// package registers, and the rewritten directive still decodes.
func TestDelegationDirectiveRewriteStillDecodes(t *testing.T) {
	const subject = "agent@example.test"
	payload := delegation.RevocationDirectiveV1{
		TenantID: "tenant-a", SubjectID: subject, Reason: "retire " + subject, Watermark: 42,
	}
	event, err := delegation.Encode(payload)
	if err != nil {
		t.Fatal(err)
	}
	rewritten, changed, err := events.PseudonymizeEventDataForSubject(
		event.Data, event.TenantID, subject, event.Type, event.SchemaVersion,
	)
	if err != nil || !changed || bytes.Contains(rewritten, []byte(subject)) {
		t.Fatalf("delegation rewrite changed=%t err=%v data=%s", changed, err, rewritten)
	}
	decoded, err := delegation.Decode(eventspec.Event{
		Type: event.Type, TenantID: event.TenantID, SchemaVersion: event.SchemaVersion, Data: rewritten,
	})
	if err != nil {
		t.Fatalf("rewritten delegation directive no longer decodes: %v", err)
	}
	directive, ok := decoded.(delegation.RevocationDirectiveV1)
	if !ok || directive.SubjectID == subject || directive.Reason != "" {
		t.Fatalf("delegation directive rewrite = %#v", decoded)
	}
}

// The version that names the watermark by the tenant's keyed reference has the
// same erasure behavior as version 1, and its watermark reference survives the
// rewrite untouched.
func TestDelegationDirectiveV2RewriteStillDecodes(t *testing.T) {
	const subject = "agent@example.test"
	const ref = uint64(1<<52 + 12345)
	event, err := delegation.Encode(delegation.RevocationDirectiveV2{
		TenantID: "tenant-a", SubjectID: subject, Reason: "retire " + subject, WatermarkRef: ref,
	})
	if err != nil {
		t.Fatal(err)
	}
	if event.SchemaVersion != delegation.RevocationDirectiveSchemaV2 {
		t.Fatalf("schema version = %d, want %d", event.SchemaVersion, delegation.RevocationDirectiveSchemaV2)
	}
	rewritten, changed, err := events.PseudonymizeEventDataForSubject(
		event.Data, event.TenantID, subject, event.Type, event.SchemaVersion,
	)
	if err != nil || !changed || bytes.Contains(rewritten, []byte(subject)) {
		t.Fatalf("delegation v2 rewrite changed=%t err=%v data=%s", changed, err, rewritten)
	}
	decoded, err := delegation.Decode(eventspec.Event{
		Type: event.Type, TenantID: event.TenantID, SchemaVersion: event.SchemaVersion, Data: rewritten,
	})
	if err != nil {
		t.Fatalf("rewritten v2 directive no longer decodes: %v", err)
	}
	directive, ok := decoded.(delegation.RevocationDirectiveV2)
	if !ok || directive.SubjectID == subject || directive.Reason != "" || directive.WatermarkRef != ref {
		t.Fatalf("delegation v2 directive rewrite = %#v", decoded)
	}
}
