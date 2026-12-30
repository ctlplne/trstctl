// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/managedkeystate"
	"trstctl.com/trstctl/internal/store"
)

func TestManagedKeyFailureLedger(t *testing.T) {
	for _, tc := range []struct{ detail, want string }{
		{"signer_capacity", "managed_keys.tenant_key_limits"},
		{"deletion_pending", "check provider inventory and confirm purge"},
		{"unrecognized provider diagnostics", "operation ID"},
		{"", "operation ID"},
	} {
		row := store.OperationLedgerRow{Source: "managed_key_operation", Status: "failed", Origin: "requested rotate", Detail: tc.detail}
		state, reason := normalizeOperation(row, "")
		if state != opStateFailed || !strings.Contains(reason, tc.want) || strings.Contains(reason, "provider diagnostics") {
			t.Errorf("unsafe or missing guidance for %q: %s", tc.detail, reason)
		}
	}
}

func TestManagedKeyFailureStatusOnlyDisclosesTrustedOutcomes(t *testing.T) {
	id := "managedkey:" + strings.Repeat("d", 64)
	const untrusted = "unrecognized provider diagnostics"
	for _, tc := range []struct{ name, status, state, detail, code, action string }{
		{"queued", "queued", "", managedkeystate.SignerCapacityFailure, "", ""},
		{"scheduled deletion completed", "completed", managedkeystate.DeletionPending, "", "", ""},
		{"limit", "failed", "", managedkeystate.SignerCapacityFailure, "signer_capacity", "managed_keys.tenant_key_limits"},
		{"pending proof cleanup", "failed", managedkeystate.DeletionPending, untrusted, "deletion_pending", "check provider inventory and confirm purge"},
		{"unrecognized", "failed", "", untrusted, "operation_failed", "operation ID"},
		{"substring", "failed", "", managedkeystate.SignerCapacityFailure + " " + untrusted, "operation_failed", "operation ID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			op := store.ManagedKeyOperation{OperationID: id, Provider: "azure-key-vault", Action: "rotate", Status: tc.status, LastError: tc.detail, ResultState: tc.state}
			for _, audit := range []bool{false, true} {
				res := managedKeyStatus(op, audit)
				raw, err := json.Marshal(res)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(raw), untrusted) || res.FailureCode != tc.code || !strings.Contains(res.NextAction, tc.action) {
					t.Fatalf("unexpected result: %s", raw)
				}
				if tc.status != "failed" && (res.NextAction != "" || strings.Contains(string(raw), "failure_code") || strings.Contains(string(raw), "next_action")) {
					t.Fatalf("nonfailure has recovery fields: %s", raw)
				}
				want := ""
				if audit {
					want = "/api/v1/audit/events?q=" + url.QueryEscape(id)
				}
				if res.AuditURL != want {
					t.Fatalf("audit URL = %q, want %q", res.AuditURL, want)
				}
				if tc.code != "" {
					action := managedKeyRecovery(tc.code)
					if !audit {
						action += " Ask an audit reader to check this operation ID."
					}
					if res.NextAction != action {
						t.Fatal("operation must match ledger guidance and include a handoff only without audit access")
					}
				}
			}
		})
	}
}
