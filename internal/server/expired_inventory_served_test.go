// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/switchkit"
)

// An expired observation belongs in inventory, never in a transfer plan.
// A second export links to the first observation and must not change its facts.
func TestServedExpiredInventorySurvivesReimport(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "expiry-review", "*")
	salt := uuid.NewString()
	fp := crypto.SHA256Hex([]byte(salt))
	expiry := time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC)
	csv := "fingerprint_sha256,not_after,common_name,owner_email,application\n" +
		fp + ",2021-01-01,expired.example.test,billing@example.test,billing\n" +
		fp + ",2021-01-01,expired.example.test,billing@example.test,billing\n" +
		"bad,2021-01-01,invalid.example.test,,\n"
	before, err := h.store.CertificateHealth(ctx, h.tenant, time.Now(), 10)
	if err != nil {
		t.Fatal(err)
	}
	var originalID, originalSource, originalDigest string
	for round := 0; round < 2; round++ {
		request := map[string]any{"name": "expired history", "export": csv}
		code, out := doBearer(t, h.ts, http.MethodPost, "/api/v1/switching/imports/preview", admin, "", request)
		var preview switchkit.Report
		if code != http.StatusOK || json.Unmarshal(out, &preview) != nil || preview.Known != round || preview.Counts[switchkit.OutcomeExpired] != 1 || preview.Counts[switchkit.OutcomeDuplicate] != 1 || preview.Counts[switchkit.OutcomeUnparseable] != 1 || preview.Digest == "" {
			t.Fatalf("preview %d returned %d with unexpected inventory matches or outcomes: %d %v", round, code, preview.Known, preview.Counts)
		}
		if round == 0 {
			originalDigest = preview.Digest
		} else {
			if preview.Digest == originalDigest {
				t.Fatal("new inventory absent from preview digest")
			}
			request["preview_digest"] = originalDigest
			if stale, _ := doBearer(t, h.ts, http.MethodPost, "/api/v1/switching/imports", admin, "expiry-stale-"+salt, request); stale != http.StatusConflict {
				t.Fatalf("previous review returned %d, want conflict", stale)
			}
		}
		request["preview_digest"] = preview.Digest
		code, out = doBearer(t, h.ts, http.MethodPost, "/api/v1/switching/imports", admin, fmt.Sprintf("expiry-%d-%s", round, salt), request)
		var started struct {
			ID string `json:"id"`
		}
		if code != http.StatusCreated || json.Unmarshal(out, &started) != nil || started.ID == "" {
			t.Fatalf("import %d returned %d with no receipt", round, code)
		}
		deadline := time.Now().Add(30 * time.Second)
		for {
			applySwitchingImportsPass(t, h, ctx)
			imp, err := h.store.GetSwitchingImport(ctx, h.tenant, started.ID)
			if err != nil {
				t.Fatal(err)
			}
			if imp.Status == "completed" {
				if imp.RowsRecorded != 3 || imp.RowsApplied != 1 {
					t.Fatalf("recorded %d, applied %d", imp.RowsRecorded, imp.RowsApplied)
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("inventory import did not complete")
			}
		}
		rows, err := h.store.ListSwitchingImportRows(ctx, h.tenant, started.ID, "", "", 0, 10)
		if err != nil || len(rows) != 3 {
			t.Fatalf("import rows: %v, count %d", err, len(rows))
		}
		first := rows[0]
		if first.Outcome != switchkit.OutcomeExpired || first.AppliedAt == nil || first.CertificateID == "" || first.Linked != (round == 1) || first.SourceRoute == nil || !first.SourceRoute.InventoryOnly || first.Reason == "" || rows[1].AppliedAt != nil || rows[2].AppliedAt != nil || rows[1].CertificateID != "" || rows[2].CertificateID != "" {
			t.Fatalf("incorrect historical and rejected receipts at round %d", round)
		}
		cert, err := h.store.GetCertificate(ctx, h.tenant, first.CertificateID)
		if err != nil {
			t.Fatal(err)
		}
		if round == 0 {
			originalID = cert.ID
			originalSource = orchestrator.SwitchingImportSource(started.ID)
		}
		if cert.Fingerprint != fp || cert.ID != originalID || cert.Source != originalSource || cert.NotAfter == nil || !cert.NotAfter.Equal(expiry) || cert.OwnerID == nil || cert.IssuanceIdempotencyKey != "" {
			t.Fatalf("history lost its owner, source or expiry, or acquired renewal authority in round %d", round)
		}
		assignment := map[string]any{"row_number": first.Row, "target_id": uuid.NewString()}
		planRequest := map[string]any{"name": "historical row", "assignments": []any{assignment}}
		code, out = doBearer(t, h.ts, http.MethodPost, "/api/v1/switching/imports/"+started.ID+"/waves/preview", admin, "", planRequest)
		var plan struct {
			Rows     []json.RawMessage `json:"rows"`
			Excluded []struct {
				Row    int    `json:"row_number"`
				Reason string `json:"reason"`
			} `json:"excluded"`
			StopRenewing []string `json:"stop_renewing"`
		}
		if code != http.StatusOK || json.Unmarshal(out, &plan) != nil || len(plan.Rows) != 0 || len(plan.StopRenewing) != 0 || len(plan.Excluded) != 1 ||
			plan.Excluded[0].Row != first.Row || !strings.Contains(plan.Excluded[0].Reason, "expired") {
			t.Fatalf("expired observation must be excluded explicitly, got %d %+v", code, plan)
		}
		after, err := h.store.CertificateHealth(ctx, h.tenant, time.Now(), 10)
		if err != nil {
			t.Fatal(err)
		}
		if after.Summary.Total != before.Summary.Total+1 || after.Summary.ImportedCount != before.Summary.ImportedCount+1 || after.Summary.Expired != before.Summary.Expired+1 {
			t.Fatalf("inventory before %+v, after %+v", before.Summary, after.Summary)
		}
	}
}
