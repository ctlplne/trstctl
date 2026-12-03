// SPDX-License-Identifier: BUSL-1.1

package auditanchor_test

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/auditanchor"
	"trstctl.com/trstctl/internal/auditchain"
	"trstctl.com/trstctl/internal/eventspec"
)

// TestC0387CSVActorCellsAreInertAndStillVerify pins that an identity whose
// subject reads as a spreadsheet formula is written as an inert cell, and the
// offline verifier recovers the exact hashed subject.
func TestC0387CSVActorCellsAreInertAndStillVerify(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	subjects := []string{"=HYPERLINK(\"http://evil.example\",\"x\")", "+1+1", "-2", "@SUM(A1)", " =pad", "'=quoted", "'plain", "alice@example.test"}
	var recs []auditchain.Record
	for i, s := range subjects {
		recs = append(recs, auditchain.Record{
			Sequence: uint64(i + 1), ID: "r" + string(rune('a'+i)), Type: "identity.created", TenantID: "t1", Time: at.Add(time.Duration(i) * time.Second),
			Actor: &eventspec.Actor{Subject: s, Roles: []string{"admin"}},
		})
	}
	head := auditchain.Seal(recs)
	h := newHarness(t, at.Add(time.Hour))
	anchor, err := auditanchor.AnchorHead(t.Context(), h.authority, head)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := auditanchor.WriteRecords(&buf, auditanchor.FormatCSV, recs, "", head, anchor); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(bytes.NewReader(buf.Bytes())).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows[1 : len(rows)-1] {
		if cell := strings.TrimLeft(row[5], "\t\r\n "); cell != "" && strings.ContainsRune("=+-@", rune(cell[0])) {
			t.Fatalf("actor_subject cell %q would run as a formula", row[5])
		}
	}
	verified, err := auditanchor.VerifyCSVArtifact(buf.Bytes(), h.rootDER, 2*time.Hour)
	if err != nil {
		t.Fatalf("export with formula-shaped subjects no longer verifies: %v", err)
	}
	for i, r := range verified {
		if r.Actor == nil || r.Actor.Subject != subjects[i] {
			t.Fatalf("record %d subject = %+v, want the exact %q", i, r.Actor, subjects[i])
		}
	}
}
