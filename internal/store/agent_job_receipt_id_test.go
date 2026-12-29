// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
)

// C0543, M0067: the receipt ID of a verified host job names the job by the
// tenant's keyed reference. The legacy shape stays readable for work that began
// before the change, and each shape is valid only at its own schema version.

func cutoverFixture(tenant, receiptID string, signedJob int64, attempt int) store.CertificateReprotectionCutover {
	return store.CertificateReprotectionCutover{IdentityID: "id", TargetID: "target",
		OldCertificateID: "old", OldFingerprint: "old-fp", NewCertificateID: "new", NewFingerprint: "new-fp",
		OldAuthorityID: "ca-old", NewAuthorityID: "ca-new", JobID: "job-1", ReceiptID: receiptID,
		ReceiptStatement: fmt.Sprintf("trstctl-agent-job-receipt/v2\ntenant=%s\nagent=qa-host\njob=%d\nattempt=%d\noutcome=verified\nevidence=e\ndetail=d\ncredential_fingerprint=new-fp\nkey_origin=host_agent\nkey_storage=file\nkey_exportable=false\nkey_generated_by=qa\nissued_at=1\n", tenant, signedJob, attempt),
		ReceiptSignature: "cWEtc2lnbmF0dXJl", ReceiptSignerFingerprint: "agent-fp"}
}

func TestAgentJobReceiptIDShapesAreStrictPerVersion(t *testing.T) {
	const row, attempt = int64(4242), 3
	v2, ok := store.AgentJobVerifiedReceiptID(tenantA, row, attempt)
	if !ok || strings.Contains(v2, ":"+strconv.FormatInt(row, 10)+":") || !strings.HasPrefix(v2, "agent-job:v2:") {
		t.Fatalf("reference receipt %q (%v) carries the raw row or lacks the tag", v2, ok)
	}
	signed := tenantview.MaskID(tenantA, tenantview.OutboxID, row)
	legacy := store.AgentJobLegacyVerifiedReceiptID(signed, attempt)
	if got, gotAttempt, ok := store.AgentJobReceiptSignedJob(tenantA, v2); !ok || got != signed || gotAttempt != attempt {
		t.Fatalf("reference receipt resolves to job %d attempt %d (%v), want %d %d", got, gotAttempt, ok, signed, attempt)
	}
	if got, _, ok := store.AgentJobReceiptSignedJob(tenantA, legacy); !ok || got != signed {
		t.Fatalf("legacy receipt resolves to %d (%v)", got, ok)
	}
	reference := cutoverFixture(tenantA, v2, signed, attempt)
	old := cutoverFixture(tenantA, legacy, signed, attempt)
	if err := store.ValidateCertificateReprotectionCutoverAt(tenantA, store.CertificateReprotectionCutoverRefSchemaVersion, reference); err != nil {
		t.Fatalf("reference shape at the reference version: %v", err)
	}
	if err := store.ValidateCertificateReprotectionCutoverAt(tenantA, 1, old); err != nil {
		t.Fatalf("legacy shape at version 1: %v", err)
	}
	// The strict shape rule: an event cannot pick its own interpretation.
	if store.ValidateCertificateReprotectionCutoverAt(tenantA, 1, reference) == nil {
		t.Fatal("reference receipt accepted at version 1")
	}
	if store.ValidateCertificateReprotectionCutoverAt(tenantA, store.CertificateReprotectionCutoverRefSchemaVersion, old) == nil {
		t.Fatal("legacy receipt accepted at the reference version")
	}
	// Either shape is readable where the version is not known.
	if store.ValidateCertificateReprotectionCutover(tenantA, reference) != nil || store.ValidateCertificateReprotectionCutover(tenantA, old) != nil {
		t.Fatal("version-less validation refuses a known shape")
	}
	// The statement the agent signed must carry the number the receipt resolves to.
	if store.ValidateCertificateReprotectionCutoverAt(tenantA, store.CertificateReprotectionCutoverRefSchemaVersion,
		cutoverFixture(tenantA, v2, signed+1, attempt)) == nil {
		t.Fatal("reference receipt accepted beside a statement of another job")
	}
	if store.ValidateCertificateReprotectionCutoverAt(tenantA, store.CertificateReprotectionCutoverRefSchemaVersion,
		cutoverFixture(tenantA, v2, signed, attempt+1)) == nil {
		t.Fatal("reference receipt accepted beside a statement of another attempt")
	}
}

func TestAgentJobReceiptIDParsesWholeSegmentsOnly(t *testing.T) {
	const tenant = tenantA
	v2, _ := store.AgentJobVerifiedReceiptID(tenant, 77, 1)
	cases := map[string]bool{
		"agent-job:42:1:verified":        true,
		"agent-job:042:1:verified":       false, // not a canonical number
		"agent-job:+42:1:verified":       false,
		"agent-job:42:01:verified":       false,
		"agent-job:42:1:verified:x":      false, // trailing segment
		"agent-job:42:1:verified ":       false,
		" agent-job:42:1:verified":       false,
		"agent-job:42:0:verified":        false,
		"agent-job:0:1:verified":         false,
		"agent-job:42:1:failed":          false,
		"agent-job:v2:42:1:verified":     false, // a raw number under the reference tag
		"agent-job:v3:" + "1:1:verified": false,
		"agent-job:" + strconv.FormatInt(tenantview.RefBase+5, 10) + ":1:verified": false, // a reference without the tag
		v2:       true,
		v2 + ":": false,
	}
	for id, want := range cases {
		legacy, ref := store.AgentJobReceiptShape(id)
		if (legacy || ref) != want {
			t.Errorf("%q: shape (%v, %v), want valid=%v", id, legacy, ref, want)
		}
	}
	// A prefix of one number's text never stands for another.
	a, _ := store.AgentJobVerifiedReceiptID(tenant, 12, 1)
	b, _ := store.AgentJobVerifiedReceiptID(tenant, 123, 1)
	ja, _, _ := store.AgentJobReceiptSignedJob(tenant, a)
	jb, _, _ := store.AgentJobReceiptSignedJob(tenant, b)
	if ja == jb {
		t.Fatal("two jobs share a receipt")
	}
}

// The reference hides the order and the distance of the jobs, for either
// tenant, and the two tenants do not share a reference for one job.
func TestAgentJobReceiptReferencesRevealNeitherOrderNorDistance(t *testing.T) {
	pairs := [][2]int64{{10, 11}, {10, 5_000_010}, {100, 101}, {7, 4_000_000}}
	for i := int64(0); i < 60; i++ {
		pairs = append(pairs, [2]int64{20 + i, 1_000 + 37*i})
	}
	ref := func(tenant string, row int64) int64 {
		id, ok := store.AgentJobVerifiedReceiptID(tenant, row, 1)
		if !ok {
			t.Fatalf("no reference for row %d", row)
		}
		n, err := strconv.ParseInt(strings.Split(id, ":")[2], 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	inversions, shared := 0, 0
	for _, p := range pairs {
		for _, tenant := range []string{tenantA, tenantB} {
			lo, hi := ref(tenant, p[0]), ref(tenant, p[1])
			if lo == p[0] || hi == p[1] {
				t.Fatalf("%s: raw rows in the receipt", tenant)
			}
			if d := hi - lo; d == p[1]-p[0] || d == p[0]-p[1] {
				t.Fatalf("%s: the distance between rows %d and %d shows through", tenant, p[0], p[1])
			}
			if hi < lo {
				inversions++
			}
		}
		if ref(tenantA, p[0]) == ref(tenantB, p[0]) {
			shared++
		}
	}
	if inversions == 0 {
		t.Fatal("every pair keeps its order: the order shows through")
	}
	if shared != 0 {
		t.Fatalf("two tenants share a reference for one row %d times", shared)
	}
}

func TestAgentJobReceiptAttemptFitsNativeInt(t *testing.T) {
	v2, ok := store.AgentJobVerifiedReceiptID(tenantA, 77, 1)
	if !ok {
		t.Fatal("no receipt for test job")
	}
	for _, base := range []string{"agent-job:42:1:verified", v2} {
		for _, tc := range []struct {
			digits string
			valid  bool
		}{
			{"2147483647", true},
			{"4294967297", strconv.IntSize == 64}, // truncation on a 32-bit host would yield attempt 1
			{"9007199254740992", strconv.IntSize == 64},
			{"9007199254740993", false},
			{"01", false},
			{"+1", false},
		} {
			id := strings.Replace(base, ":1:verified", ":"+tc.digits+":verified", 1)
			legacy, current := store.AgentJobReceiptShape(id)
			if (legacy || current) != tc.valid {
				t.Errorf("receipt %q accepted = %v, want %v", id, legacy || current, tc.valid)
			}
		}
	}
}
