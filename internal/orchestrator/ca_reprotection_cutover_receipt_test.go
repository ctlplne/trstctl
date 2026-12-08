// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
)

const cutoverTenant = "11111111-1111-4111-8111-111111111111"

func cutoverWith(receiptID string, signedJob int64, attempt int, issuedAt int) store.CertificateReprotectionCutover {
	return store.CertificateReprotectionCutover{IdentityID: "id", TargetID: "target",
		OldCertificateID: "old", OldFingerprint: "old-fp", NewCertificateID: "new", NewFingerprint: "new-fp",
		OldAuthorityID: "ca-old", NewAuthorityID: "ca-new", JobID: "job-1", ReceiptID: receiptID,
		ReceiptStatement: fmt.Sprintf("trstctl-agent-job-receipt/v2\ntenant=%s\nagent=qa-host\njob=%d\nattempt=%d\noutcome=verified\nevidence=e\ndetail=d\ncredential_fingerprint=new-fp\nkey_origin=host_agent\nkey_storage=file\nkey_exportable=false\nkey_generated_by=qa\nissued_at=%d\n", cutoverTenant, signedJob, attempt, issuedAt),
		ReceiptSignature: "cWEtc2lnbmF0dXJl", ReceiptSignerFingerprint: "agent-fp"}
}

// C0543: a cutover whose receipt names its job by reference is written at the
// reference version; a legacy receipt keeps version 1. A retry of work that
// began before the upgrade, now in the reference shape, is the retained cutover.
func TestCutoverVersionFollowsTheReceiptShapeAndALegacyFirstWriterIsHonored(t *testing.T) {
	const row, attempt = int64(31337), 2
	signed := tenantview.MaskID(cutoverTenant, tenantview.OutboxID, row)
	ref, ok := store.AgentJobVerifiedReceiptID(cutoverTenant, row, attempt)
	if !ok {
		t.Fatal("no reference receipt")
	}
	legacyID := store.AgentJobLegacyVerifiedReceiptID(signed, attempt)
	fresh, old := cutoverWith(ref, signed, attempt, 1), cutoverWith(legacyID, signed, attempt, 1)
	if v := certificateReprotectionCutoverVersion(fresh); v != store.CertificateReprotectionCutoverRefSchemaVersion {
		t.Fatalf("reference receipt written at version %d", v)
	}
	if v := certificateReprotectionCutoverVersion(old); v != 1 {
		t.Fatalf("legacy receipt written at version %d", v)
	}
	if strings.Contains(ref, fmt.Sprintf(":%d:", row)) {
		t.Fatalf("the raw row is in %q", ref)
	}
	retained, _ := json.Marshal(old)
	// The retained legacy event (version 1) is the same cutover as the retry in
	// the reference shape, including with a fresh signature time.
	if !sameCertificateReprotectionObservation(cutoverTenant, 1, retained, cutoverWith(ref, signed, attempt, 9), 2) {
		t.Fatal("a retained legacy cutover is not recognized as the same work in the reference shape")
	}
	retainedRef, _ := json.Marshal(fresh)
	if !sameCertificateReprotectionObservation(cutoverTenant, 2, retainedRef, fresh, 2) {
		t.Fatal("a reference cutover is not its own retry")
	}
	// Another job, another attempt, or a changed observation is not.
	otherRow, _ := store.AgentJobVerifiedReceiptID(cutoverTenant, row+1, attempt)
	otherSigned := tenantview.MaskID(cutoverTenant, tenantview.OutboxID, row+1)
	for name, next := range map[string]store.CertificateReprotectionCutover{
		"job": cutoverWith(otherRow, otherSigned, attempt, 1),
		"attempt": func() store.CertificateReprotectionCutover {
			r, _ := store.AgentJobVerifiedReceiptID(cutoverTenant, row, attempt+1)
			return cutoverWith(r, signed, attempt+1, 1)
		}(),
		"receipt": func() store.CertificateReprotectionCutover {
			c := cutoverWith(ref, signed, attempt, 1)
			c.ReceiptStatement = strings.Replace(c.ReceiptStatement, "evidence=e", "evidence=other", 1)
			return c
		}(),
		"successor": func() store.CertificateReprotectionCutover {
			c := cutoverWith(ref, signed, attempt, 1)
			c.NewAuthorityID = "ca-other"
			return c
		}(),
	} {
		if sameCertificateReprotectionObservation(cutoverTenant, 1, retained, next, certificateReprotectionCutoverVersion(next)) {
			t.Errorf("a different %s was taken for the retained cutover", name)
		}
	}
	// The legacy shape does not pass at the reference version, nor the reverse.
	if sameCertificateReprotectionObservation(cutoverTenant, 2, retained, fresh, 2) {
		t.Error("a legacy payload was accepted as a version 2 retained event")
	}
}
