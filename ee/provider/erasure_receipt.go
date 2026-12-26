// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/events"
)

// ErasureReceipt states what an erasure removed: counts by kind of record and
// no content. It is read from the event history, so it outlives the customer.
type ErasureReceipt struct {
	TenantID       string         `json:"tenant_id"`
	RequestEventID string         `json:"request_event_id"`
	RequestedBy    string         `json:"requested_by"`
	RequestedAt    time.Time      `json:"requested_at"`
	ErasedAt       time.Time      `json:"erased_at"`
	Records        map[string]int `json:"records_by_kind"`
	Total          int            `json:"total"`
}

// SignedErasureReceipt is a receipt with the deployment's audit-evidence
// signature over its JSON bytes.
type SignedErasureReceipt struct {
	Receipt   ErasureReceipt   `json:"receipt"`
	Signature ReceiptSignature `json:"signature"`
}

// ReceiptSignature names the key and carries the JWS.
type ReceiptSignature struct {
	Alg   string `json:"alg"`
	KeyID string `json:"key_id"`
	JWS   string `json:"jws"`
}

// ErasureReceipt returns the receipt of the customer's last finished erasure.
// The operator who asked for it may read it, and so may a Provider
// administrator; the customer's grants are gone by then.
func (s *Service) ErasureReceipt(ctx context.Context, actor Operator, tenantID string) (SignedErasureReceipt, error) {
	if err := s.requirePermission(ctx, actor, PermTenantsLifecycle); err != nil {
		return SignedErasureReceipt{}, err
	}
	if s.offboarding == nil || s.offboarding.log == nil || s.receiptKey == nil {
		return SignedErasureReceipt{}, fmt.Errorf("%w: erasure receipts need the event log and the audit-evidence key", ErrForbidden)
	}
	receipt, err := readErasureReceipt(ctx, s.offboarding.log, tenantID)
	if err != nil {
		return SignedErasureReceipt{}, err
	}
	if receipt.RequestedBy != actor.ID && actor.Role != OperatorAdmin {
		return SignedErasureReceipt{}, ErrNotFound
	}
	canonical, err := json.Marshal(receipt)
	if err != nil {
		return SignedErasureReceipt{}, err
	}
	jws, err := s.receiptKey.SignArtifact(jose.ArtifactTenantErasureReceipt, canonical)
	if err != nil {
		return SignedErasureReceipt{}, fmt.Errorf("provider: sign erasure receipt: %w", err)
	}
	return SignedErasureReceipt{Receipt: receipt,
		Signature: ReceiptSignature{Alg: "RS256", KeyID: s.receiptKey.KeyID(), JWS: jws}}, nil
}

func readErasureReceipt(ctx context.Context, log *events.Log, tenantID string) (ErasureReceipt, error) {
	var requested ErasureReceipt
	var finished bool
	visit := func(event events.Event) error {
		if event.TenantID != tenantID || event.SensitiveErased {
			return nil
		}
		switch event.Type {
		case AuditTenantErasureRequested:
			var payload AuthorityEvent
			if err := json.Unmarshal(event.Data, &payload); err != nil || payload.Erasure == nil {
				return errors.New("provider: retained erasure request cannot be read")
			}
			requested = ErasureReceipt{TenantID: tenantID, RequestEventID: event.ID, RequestedBy: payload.Audit.OperatorID,
				RequestedAt: payload.Audit.At, Records: payload.Erasure.Records}
			finished = false
		case AuditTenantErasureCompleted:
			if event.ID == erasureCompletionPrefix+requested.RequestEventID {
				requested.ErasedAt, finished = event.Time.UTC(), true
			}
		}
		return nil
	}
	// Only this customer's two kinds of event are read, however long the history of all is.
	err := log.WithHistoryRead(ctx, func(read context.Context) error {
		head, err := log.LastSequence(read)
		if err != nil {
			return err
		}
		return log.ReplayTenantTypesThrough(read, tenantID, 1, head, []string{AuditTenantErasureRequested, AuditTenantErasureCompleted}, visit)
	})
	if err != nil {
		return ErasureReceipt{}, fmt.Errorf("provider: read erasure history: %w", err)
	}
	if !finished {
		return ErasureReceipt{}, ErrNotFound
	}
	if requested.Records == nil {
		requested.Records = map[string]int{}
	}
	for _, n := range requested.Records {
		requested.Total += n
	}
	return requested, nil
}
