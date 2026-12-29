// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/discovery/segmentscan"
	"trstctl.com/trstctl/internal/store"
)

// An endpoint that serves another certificate closes the finding of the old one, a later scan
// that sees the old certificate again opens it again, an unchanged certificate adds nothing to the
// cryptographic inventory within a day, and a changed key retires the old key's fact there.
func TestServedRelayScansCloseAndReopenTheFindingsOfReplacedCertificates(t *testing.T) {
	h := newDiscoveryRelayHarness(t, "replaced-segment")
	ctx := context.Background()
	const (
		sourceID = "00000000-0000-4000-8000-0000000b0001"
		address  = "10.9.9.9:443"
	)
	runIDs := []string{
		"00000000-0000-4000-8000-0000000b0011", "00000000-0000-4000-8000-0000000b0012",
		"00000000-0000-4000-8000-0000000b0013", "00000000-0000-4000-8000-0000000b0014",
	}
	now := time.Now().UTC()
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		if err := h.store.ApplyDiscoverySourceUpsertedTx(ctx, tx, store.DiscoverySource{
			ID: sourceID, TenantID: h.tenant, Kind: "network", Name: "replaced", Config: json.RawMessage(`{}`), CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return err
		}
		for _, run := range runIDs {
			if err := h.store.ApplyDiscoveryRunQueuedTx(ctx, tx, store.DiscoveryRun{
				ID: run, TenantID: h.tenant, SourceID: sourceID, Status: "running", RequestedBy: "test", CreatedAt: now,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	served := make([]segmentscan.Finding, 2)
	for i := range served {
		key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(key.Destroy)
		der, err := crypto.SelfSignedTransportCert(key, fmt.Sprintf("endpoint-%d.replaced.test", i), 48*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		info, err := certinfo.InspectDER(der)
		if err != nil {
			t.Fatal(err)
		}
		served[i] = segmentscan.Finding{Address: address, Fingerprint: info.SHA256Fingerprint, CertificateDER: der}
	}
	sight := func(run int, finding segmentscan.Finding) {
		t.Helper()
		intent := segmentscan.Intent{ID: runIDs[run], SourceID: sourceID, Mode: segmentscan.ModeTLS}
		if err := h.srv.recordRelayDiscoveryFinding(ctx, h.tenant, h.agent, agentRowID(h.tenant, h.agent), fmt.Sprintf("scan-%d", run), intent, finding); err != nil {
			t.Fatalf("scan %d: %v", run+1, err)
		}
	}
	triage := func(finding segmentscan.Finding) (status, reason string) {
		t.Helper()
		if err := h.store.SystemPool().QueryRow(ctx,
			`SELECT triage_status, triage_reason FROM discovery_findings WHERE tenant_id = $1 AND fingerprint = $2`,
			h.tenant, finding.Fingerprint).Scan(&status, &reason); err != nil {
			t.Fatalf("finding of %s: %v", finding.Fingerprint, err)
		}
		return status, reason
	}
	observed := func() []store.CryptoAsset {
		t.Helper()
		assets, err := h.store.ListCryptoAssets(ctx, h.tenant)
		if err != nil {
			t.Fatal(err)
		}
		var out []store.CryptoAsset
		for _, a := range assets {
			if a.Kind == "certificate-key" && a.Location == address {
				out = append(out, a)
			}
		}
		return out
	}

	sight(0, served[0])
	first := observed()
	if len(first) != 1 || first[0].CertificateFingerprint != served[0].Fingerprint || first[0].LastObservedAt == nil {
		t.Fatalf("after the first scan the inventory holds %+v, want the one key the endpoint serves", first)
	}

	sight(1, served[0])
	again := observed()
	if len(again) != 1 || !again[0].LastObservedAt.Equal(*first[0].LastObservedAt) {
		t.Fatalf("an unchanged certificate wrote a second sighting: %+v then %+v", first, again)
	}
	if status, _ := triage(served[0]); status == "remediated" {
		t.Fatalf("the finding of the certificate that is still served is %q", status)
	}

	sight(2, served[1])
	if status, reason := triage(served[0]); status != "remediated" || !strings.Contains(reason, "another certificate") {
		t.Fatalf("after the replacement the old finding is %q (%q), want it closed with the reason", status, reason)
	}
	if status, _ := triage(served[1]); status == "remediated" {
		t.Fatalf("the finding of the new certificate is %q", status)
	}
	changed := observed()
	if len(changed) != 1 || changed[0].CertificateFingerprint != served[1].Fingerprint {
		t.Fatalf("after the key changed the inventory holds %+v, want only the new key", changed)
	}

	sight(3, served[0])
	if status, _ := triage(served[0]); status != "unmanaged" {
		t.Fatalf("the old certificate is served again but its finding is %q, want it open (unmanaged)", status)
	}
	if status, reason := triage(served[1]); status != "remediated" || !strings.Contains(reason, "another certificate") {
		t.Fatalf("the certificate that left again is %q (%q), want it closed", status, reason)
	}
}
