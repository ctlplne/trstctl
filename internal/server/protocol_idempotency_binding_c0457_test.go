// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
)

// C0457: a protocol issuance key is bound to the request that first used it.
// Naming another enrollment's key with a different CSR is a conflict, not that
// enrollment's certificate.
func TestC0457ProtocolIssuanceKeyIsBoundToCSR(t *testing.T) {
	h := newIssuanceDispatcherHarness(t)
	ctx := context.Background()
	caKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(caKey.Destroy)
	caDER, err := crypto.SelfSignedCACert(caKey, "C0457 CA", 90*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	signed := 0
	issuer := &protocolIssuer{
		issue: func(_ context.Context, csrDER []byte, ttl time.Duration, leafProfile crypto.LeafProfile) ([]byte, error) {
			signed++
			der, err := crypto.SignLeafFromCSRWithProfile(caDER, caKey, csrDER, ttl, leafProfile)
			if err != nil {
				return nil, err
			}
			return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
		},
		orch: h.orch, idem: orchestrator.NewIdempotency(h.store), store: h.store, log: h.log, caID: IssuingCAID(),
	}
	victim := serverTestCSR(t, "victim.example.test", nil)
	attacker := serverTestCSR(t, "attacker.example.test", nil)
	first, err := issuer.IssueProtocolLeaf(ctx, h.tenant, "scep", "txn-c0457", victim, protocolLeafTTL)
	if err != nil {
		t.Fatalf("first enrollment: %v", err)
	}
	if _, err := issuer.IssueProtocolLeaf(ctx, h.tenant, "scep", "txn-c0457", attacker, protocolLeafTTL); !errors.Is(err, orchestrator.ErrIdempotencyConflict) {
		t.Fatalf("a different CSR under the same key = %v, want an idempotency conflict", err)
	}
	again, err := issuer.IssueProtocolLeaf(ctx, h.tenant, "scep", "txn-c0457", victim, protocolLeafTTL)
	if err != nil || !bytes.Equal(first, again) || signed != 1 {
		t.Fatalf("same-CSR replay: err=%v equal=%v signed=%d, want the recorded certificate and one signing", err, bytes.Equal(first, again), signed)
	}
}
