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

// Independent vectors use the full durable operation ID, the operation's
// algorithm, and, only on rotation, the source key ID.
func TestManagedKeyUnconfirmedSearchHints(t *testing.T) {
	for _, tc := range []struct{ provider, action, source, first, second string }{
		{"aws-kms", "generate", "", "trstctl-managed-key-operation=f33734f7ea6343daa884ade51a0e3ae10d9f197d20e1b1c430e6f585e4a15b59", "alias/trstctl-op-f38bc23ca1dd522cc0ff6e8c8ccb94f57bdbc024700ad774a92298c3f9d7467e"},
		{"aws-kms", "rotate", "source-a", "trstctl-managed-key-operation=56c7cb1ffbe1a81128951cbae5cca7fdad58dab07ed0168a0761feb9bfcafb20", "alias/trstctl-op-8a9e4dd48a8cc5c521a81b30934619cad03a2edddb56b8d58d25ef9de5b8912d"},
		{"gcp-kms", "generate", "", "trstctl-g-f33734f7ea6343daa884ade51a0e3ae10d9f197d20e1b1c4", "/cryptoKeyVersions/1"},
		{"gcp-kms", "rotate", "source-a", "trstctl-r-56c7cb1ffbe1a81128951cbae5cca7fdad58dab07ed0168a", "/cryptoKeyVersions/1"},
	} {
		op := store.ManagedKeyOperation{OperationID: "managedkey:" + strings.Repeat("d", 64), Provider: tc.provider, Action: tc.action, KeyID: tc.source, Algorithm: "ECDSA-P256", Status: "queued", LastError: "untrusted diagnostic", AllocationUnconfirmed: true}
		for _, audit := range []bool{true, false} {
			res := managedKeyStatus(op, audit)
			if res.Status != "queued" || res.ResultKeyID != "" || res.FailureCode != "" || !strings.Contains(res.NextAction, tc.first) || !strings.Contains(res.NextAction, tc.second) || strings.Contains(res.NextAction, op.LastError) || (res.AuditURL != "") != audit || strings.Contains(res.NextAction, "Ask an audit reader") == audit {
				t.Errorf("%s %s missing a safe, permission-scoped search hint", tc.provider, tc.action)
			}
		}
		for _, state := range []string{"failed", "completed"} {
			op.Status = state
			if strings.Contains(managedKeyStatus(op, true).NextAction, tc.first) {
				t.Fatal("stale allocation guidance on a terminal row")
			}
		}
		op.Status = "queued"
		op.LastError = managedkeystate.AllocationUnconfirmed
		op.AllocationUnconfirmed = false
		if managedKeyStatus(op, false).NextAction != "" {
			t.Fatal("operation error prose impersonated the outbox marker")
		}
	}
}

func TestManagedKeyRecheckIsStillUncertain(t *testing.T) {
	row := store.OperationLedgerRow{Source: "managed_key_operation", Status: "queued", Origin: "requested rotate", Target: "aws-kms", Detail: managedkeystate.AllocationUnconfirmed}
	for _, status := range []string{"pending", "processing"} {
		row.OutboxStatus = status
		state, reason := normalizeOperation(row, "")
		if state != opStateUncertain || !strings.Contains(reason, "unconfirmed") {
			t.Fatal("a retry obscured an unconfirmed key creation")
		}
	}
	row.Detail = "delivery_deferred"
	if state, _ := normalizeOperation(row, ""); state != opStateExecuting {
		t.Fatal("ordinary in-flight request misclassified")
	}
}
