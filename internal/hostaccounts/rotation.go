// SPDX-License-Identifier: BUSL-1.1
package hostaccounts

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/google/uuid"
	"time"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/winaccounts"
)

const RotationDestination = "host.windows_local_accounts.rotate"
const RestoreDestination = "host.windows_local_accounts.restore"
const RotationOldCredentialName = "windows_local_account_old_password"
const RotationNewCredentialName = "windows_local_account_new_password"
const MaxRotationIntentBytes = 16 << 10
const MaxRotationReportBytes = 32 << 10

// RotationIntent contains public authority only. Queued time is not a native
// deadline: an offline host must execute this same generation on its return.
// A live delivery lease bounds credential redemption and native execution.
type RotationIntent struct {
	RotationID              string                      `json:"rotation_id"`
	AccountID               string                      `json:"account_id"`
	TenantID                string                      `json:"tenant_id"`
	AgentID                 string                      `json:"agent_id"`
	InventoryRunID          string                      `json:"inventory_run_id"`
	PredecessorGenerationID string                      `json:"predecessor_generation_id"`
	Native                  winaccounts.RotationBinding `json:"native"`
	BindingDigest           string                      `json:"binding_digest"`
	ForwardReceiptID        string                      `json:"forward_receipt_id,omitempty"`
}

// A restore follows exactly one acknowledged native change. Its generation
// also binds the signed receipt that proved which account accepted that change.
func (i RotationIntent) Destination() string {
	if i.ForwardReceiptID != "" {
		return RestoreDestination
	}
	return RotationDestination
}

// CommandID identifies the static secret command that sealed both generations.
func (i RotationIntent) CommandID() string {
	if i.ForwardReceiptID != "" {
		return i.PredecessorGenerationID
	}
	return i.RotationID
}

func restoreGeneration(tenant, forward, receipt string) string {
	return uuid.NewSHA1(uuid.NameSpaceURL, []byte("trstctl/windows-local-account/restore/v1/"+tenant+"/"+forward+"/"+receipt)).String()
}

func NewRestoreIntent(forward RotationIntent, receipt string) (RotationIntent, error) {
	if forward.Validate() != nil || forward.ForwardReceiptID != "" || !canonicalID(receipt) {
		return RotationIntent{}, errors.New("host accounts: restoring a password requires its original forward intent and receipt")
	}
	i := forward
	i.ForwardReceiptID = receipt
	i.PredecessorGenerationID = forward.RotationID
	i.RotationID = restoreGeneration(i.TenantID, forward.RotationID, receipt)
	return NewRotationIntent(i)
}

func (i RotationIntent) digest() string {
	i.BindingDigest = ""
	raw, _ := json.Marshal(i)
	return crypto.SHA256Hex(append([]byte("trstctl/windows-local-accounts/rotation/v1\x00"), raw...))
}
func NewRotationIntent(i RotationIntent) (RotationIntent, error) {
	i.BindingDigest = i.digest()
	return i, i.Validate()
}
func (i RotationIntent) Validate() error {
	if i.ForwardReceiptID != "" && (!canonicalID(i.ForwardReceiptID) || !canonicalID(i.PredecessorGenerationID) ||
		i.RotationID != restoreGeneration(i.TenantID, i.PredecessorGenerationID, i.ForwardReceiptID)) {
		return errors.New("host accounts: restore generation differs from its forward receipt")
	}
	if !canonicalID(i.RotationID) || !canonicalID(i.AccountID) || !canonicalID(i.TenantID) || !canonicalID(i.AgentID) || !canonicalID(i.InventoryRunID) || i.PredecessorGenerationID == i.RotationID || i.PredecessorGenerationID != "" && !canonicalID(i.PredecessorGenerationID) || i.Native.Validate() != nil || i.BindingDigest != i.digest() {
		return errors.New("host accounts: exact enrolled-host native rotation authority required")
	}
	return nil
}

// RotationGrant is operator-owned and local. No wildcard, remote SAM, domain
// account or inventory-read permission can imply this password-write authority.
type RotationGrant struct {
	TenantID   string `json:"tenant_id"`
	AgentID    string `json:"agent_id"`
	MachineSID string `json:"machine_sid"`
	AccountSID string `json:"account_sid"`
}

func (g RotationGrant) Validate() error {
	b := winaccounts.RotationBinding{Machine: winaccounts.Machine{Name: "local", SID: g.MachineSID, Role: 3}, Account: winaccounts.Account{Name: "local", SID: g.AccountSID, Enabled: true, PasswordRequired: true}}
	if !canonicalID(g.TenantID) || !canonicalID(g.AgentID) || b.Validate() != nil {
		return errors.New("host accounts: one exact tenant, enrolled host and local SAM SID are required for a write grant")
	}
	return nil
}
func (g RotationGrant) Allows(i RotationIntent) bool {
	return g.Validate() == nil && i.Validate() == nil && g.TenantID == i.TenantID && g.AgentID == i.AgentID && g.MachineSID == i.Native.Machine.SID && g.AccountSID == i.Native.Account.SID
}

type RotationReport struct {
	RotationID    string                     `json:"rotation_id"`
	BindingDigest string                     `json:"binding_digest"`
	ObservedAt    time.Time                  `json:"observed_at"`
	Status        string                     `json:"status"`
	Failure       string                     `json:"failure,omitempty"`
	Proof         *winaccounts.RotationProof `json:"proof,omitempty"`
}

func (r RotationReport) validShape() bool {
	if !canonicalID(r.RotationID) || len(r.BindingDigest) != 64 || r.ObservedAt.IsZero() {
		return false
	}
	switch r.Status {
	case "succeeded":
		return r.Failure == "" && r.Proof != nil && r.Proof.Binding.Validate() == nil && r.Proof.GenerationID == r.RotationID && r.Proof.NewAuthenticated && r.Proof.OldRefused && r.Proof.ObservedAt.Equal(r.ObservedAt)
	case "uncertain":
		return r.Proof == nil && (r.Failure == "execution_uncertain" || r.Failure == "journal_unavailable" || r.Failure == "native_operation_failed")
	case "not_applied":
		// A268-O1: a begun generation the account never took. The host
		// proved it by sign-in: the predecessor signs in, the prepared
		// password is refused.
		return r.Proof == nil && r.Failure == "predecessor_signs_in"
	case "refused":
		if r.Proof != nil {
			return false
		}
		switch r.Failure {
		case "local_grant_absent", "identity_mismatch", "unsupported_os", "credential_unavailable", "native_precondition_refused", "worker_busy", "cancelled":
			return true
		}
	}
	return false
}
func (r RotationReport) Validate(i RotationIntent) error {
	if i.Validate() != nil || r.RotationID != i.RotationID || r.BindingDigest != i.BindingDigest || !r.validShape() || r.Proof != nil && r.Proof.Binding != i.Native {
		return errors.New("host accounts: native rotation report differs from exact authority or proof")
	}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > MaxRotationReportBytes {
		return errors.New("host accounts: native rotation report exceeds wire bound")
	}
	return nil
}

// RotationObservationSourceIDRef is the ID of a result whose job the tenant
// knows by its keyed reference (C0543). The tenant reads event IDs and knows
// every other input, so the ID is derived from the reference, never the raw
// outbox row.
func RotationObservationSourceIDRef(tenantID string, jobRef int64, attempt int) string {
	return uuid.NewSHA1(uuid.NameSpaceURL, []byte(fmt.Sprintf("trstctl/windows-local-rotation/observed/v2/%s/%d/%d", tenantID, jobRef, attempt))).String()
}

// RotationObservationSourceID is the ID an earlier release derived from the raw
// outbox row ID. Readers look it up first so one attempt keeps one result; nothing
// new is written under it. It preserves one signed result per real claim attempt.
func RotationObservationSourceID(tenantID string, jobID int64, attempt int) string {
	return uuid.NewSHA1(uuid.NameSpaceURL, []byte(fmt.Sprintf("trstctl/windows-local-rotation/observed/%s/%d/%d", tenantID, jobID, attempt))).String()
}
