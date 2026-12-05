// SPDX-License-Identifier: BUSL-1.1

package revoke_test

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"

	agidstore "trstctl.com/trstctl/internal/agentid/delegation/store"
	"trstctl.com/trstctl/internal/agentid/revoke"
)

// C0054: a revocation may name a delegation record by its digest. The cascade
// already matches that subject; the store read the signer gate uses to refuse
// later issuance over the same record matched only the record's parties, so a
// chain revoked by record digest kept issuing. The read now also matches the
// record's own digest (either hex case), and an unrelated subject still does
// not revoke the record.
func TestC0054DirectiveNamingARecordDigestRefusesThatRecord(t *testing.T) {
	h := newHarness(t, "c0054_record_digest_directive")
	ctx := context.Background()
	seed := func(digest []byte, delegator, delegate string, seq uint64) {
		t.Helper()
		if err := h.repo.InsertDelegationRecord(ctx, tenantA, agidstore.DelegationRecord{
			RecordDigest: digest, RootAnchor: true, DelegatorID: delegator, DelegateID: delegate,
			DepthRemaining: 3, Encoded: []byte("seed"), Seq: seq,
		}); err != nil {
			t.Fatalf("seed delegation record: %v", err)
		}
	}
	revoked := []byte(strings.Repeat("\xab", 32))
	upper := []byte(strings.Repeat("\xcd", 32))
	other := []byte(strings.Repeat("\x11", 32))
	seed(revoked, "root", "agent-one", 1)
	seed(upper, "root", "agent-two", 2)
	seed(other, "root", "agent-three", 3)
	directive := func(id, subject string) {
		t.Helper()
		if err := h.repo.InsertRevocationDirectiveWithJobs(ctx, tenantA, agidstore.RevocationDirective{
			DirectiveID: id, SubjectID: subject, Reason: string(revoke.ReasonCompromise), Watermark: 3,
		}, nil); err != nil {
			t.Fatalf("seed directive %s: %v", id, err)
		}
	}
	directive("dir-digest-lower", hex.EncodeToString(revoked))
	directive("dir-digest-upper", strings.ToUpper(hex.EncodeToString(upper)))
	directive("dir-unrelated", "someone-else")

	reader := revoke.NewDirectiveRevocationReader(h.repo, ctx)
	for name, c := range map[string]struct {
		digest []byte
		want   bool
	}{"lower-case digest subject": {revoked, true}, "upper-case digest subject": {upper, true}, "record no directive names": {other, false}} {
		got, err := reader.IsRevoked(tenantA, c.digest)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got != c.want {
			t.Fatalf("%s: revoked = %v, want %v", name, got, c.want)
		}
	}
	// Another tenant's directive naming the same digest revokes nothing here.
	if got, err := reader.IsRevoked(tenantB, revoked); err != nil || got {
		t.Fatalf("another tenant sees the record revoked: %v %v", got, err)
	}
}
