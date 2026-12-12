// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/store"
)

// Exercise the supported CLI on real signed API exports, then use only the
// resulting ZIP, the separately pinned audit keys and the approved file.
func checkRecoveryArchive(t *testing.T, h *servedHarness, token string, pin []byte, before, after signedListenerCapture, restored, displaced store.Certificate, traces []string, ticket json.RawMessage, receipts []json.RawMessage) {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	record := func(name string, c store.Certificate) string {
		t.Helper()
		status, body := secretsReq(t, h, http.MethodGet, "/api/v1/certificates/"+c.ID+"/assurance-record", token, nil)
		if status != http.StatusOK {
			t.Fatalf("history %s returned HTTP %d", name, status)
		}
		return write(name, body)
	}
	array := func(rows ...json.RawMessage) []byte {
		t.Helper()
		b, err := json.Marshal(rows)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if !bytes.Equal(before.catalog, after.catalog) || len(traces) != 3 {
		t.Fatal("the approved service or its source inputs changed")
	}
	zip := filepath.Join(dir, "recovery.zip")
	trusted := []string{"cbom", "verify-application", "--audit-jwks", write("audit.json", pin), "--catalog", write("approved.json", after.catalog)}
	base := append(trusted, "--require-recovery-history", "--require-tickets", "--require-clients", "--require-traces")
	raw := []string{"--before-export", write("before.json", before.report), "--export", write("after.json", after.report),
		"--client-receipts", write("clients.json", array(receipts...)), "--assurance-file", record("restored.json", restored)}
	for _, path := range traces {
		raw = append(raw, "--trace-file", path)
	}
	tickets := write("tickets.json", array(ticket))
	replacement := record("displaced.json", displaced)
	run := func(want int, args ...string) {
		t.Helper()
		var out, diag bytes.Buffer
		code := cli.Run(t.Context(), append(base, args...), cli.Env{}, bytes.NewReader(nil), &out, &diag)
		if code != want {
			t.Fatalf("recovery verification exit %d, want %d: %s", code, want, diag.String())
		}
		if want != 0 {
			if out.Len() != 0 {
				t.Fatal("printed an unchecked recovery")
			}
			return
		}
		type history struct {
			ID          string `json:"certificate_id"`
			Fingerprint string `json:"fingerprint"`
		}
		type review struct {
			Comparison cbom.CatalogComparison `json:"comparison"`
			Clients    int                    `json:"verified_client_receipts"`
			Traces     struct {
				Verified int `json:"verified_services"`
			} `json:"trace_files"`
			Restored  []history `json:"certificate_records"`
			Displaced []history `json:"displaced_certificate_records"`
			Tickets   []struct {
				Decision  string `json:"approval_id"`
				Exception string `json:"exception_id"`
			} `json:"matched_ticket_readings"`
		}
		var result struct {
			review
			Before review `json:"before"`
		}
		if json.Unmarshal(out.Bytes(), &result) != nil || result.Before.Comparison.State != "open" || result.Comparison.State != "rolled_back" {
			t.Fatal("the archive lost the transition from pending to confirmed")
		}
		for _, r := range []review{result.Before, result.review} {
			if r.Clients != 6 || r.Traces.Verified != 1 || len(r.Tickets) != 1 || r.Tickets[0].Decision != "decision-43" || r.Tickets[0].Exception != "temporary-43" ||
				len(r.Restored) != 1 || r.Restored[0] != (history{restored.ID, restored.Fingerprint}) || len(r.Displaced) != 1 || r.Displaced[0] != (history{displaced.ID, displaced.Fingerprint}) {
				t.Fatal("certificate history, approval, exception, trace or client results missing from the verified record")
			}
			if len(r.Comparison.Services) != 1 || len(r.Comparison.Services[0].PilotChecks) != 1 || !r.Comparison.Services[0].PilotChecks[0].SignatureVerified {
				t.Fatal("the pilot did not verify in both captures")
			}
		}
	}
	run(1, append(raw, "--ticket-readings", tickets)...)
	raw = append(raw, "--assurance-file", replacement)
	run(1, raw...)
	changed := bytes.Replace(ticket, []byte("temporary-43"), []byte("different-exception"), 1)
	if bytes.Equal(changed, ticket) {
		t.Fatal("fixture has no exception")
	}
	run(1, append(raw, "--ticket-readings", write("changed.json", array(changed)))...)
	run(0, append(raw, "--ticket-readings", tickets, "--bundle-out", zip)...)
	run(0, "--bundle", zip)
	run(2, "--bundle", zip, "--ticket-readings", tickets)
	// A recipient can read a complete archive even before specifying
	// which records must be present. All supplied records still verify.
	base = trusted
	run(0, "--bundle", zip)
	t.Log("recovery ZIP verified both signed certificate histories, approval, exception, pilot, six client results and all three original trace files")
}
