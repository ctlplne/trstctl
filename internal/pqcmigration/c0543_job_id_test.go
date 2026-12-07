// SPDX-License-Identifier: BUSL-1.1

package pqcmigration

import (
	"testing"

	"trstctl.com/trstctl/internal/tenantview"
)

// C0543: the agent-signed readbacks name their job by the outbox row ID, a
// counter every tenant shares. The progress response shows each tenant its own
// form of it (the signed statement already carries that form).
func TestC0543ProgressReadbackJobIDsAreMaskedPerTenant(t *testing.T) {
	const tenantA, tenantB = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	const near, far = int64(41), int64(9_000_041)
	stored := RunProgressResponse{RunID: "r", Findings: []FindingProgress{
		{AssetID: "host", HostReadback: &HostReadback{JobID: near}},
		{AssetID: "cert", CertificateReadback: &CertificateReadback{JobID: far}},
		{AssetID: "queued"},
	}}
	shown := shownProgress(tenantA, stored)
	h, c := shown.Findings[0].HostReadback.JobID, shown.Findings[1].CertificateReadback.JobID
	if h == near || c == far || h <= 0 || c <= 0 || c-h == far-near {
		t.Fatalf("shown %d and %d for rows %d and %d", h, c, near, far)
	}
	if back, ok := tenantview.UnmaskID(tenantA, tenantview.OutboxID, h); !ok || back != near {
		t.Fatalf("host readback job does not lead back: %d %v", back, ok)
	}
	if back, ok := tenantview.UnmaskID(tenantB, tenantview.OutboxID, c); ok && back == far {
		t.Fatal("another tenant reads the same row from the shown job ID")
	}
	if other := shownProgress(tenantB, stored).Findings[0].HostReadback.JobID; other == h {
		t.Fatal("two tenants see the same job ID")
	}
	if shown.Findings[2].HostReadback != nil || shown.Findings[2].CertificateReadback != nil {
		t.Fatal("a finding without a readback gained one")
	}
	// The projection's own readbacks keep the row ID.
	if stored.Findings[0].HostReadback.JobID != near || stored.Findings[1].CertificateReadback.JobID != far {
		t.Fatal("the stored progress was edited in place")
	}
}
