// SPDX-License-Identifier: BUSL-1.1

package succession_test

import (
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/succession"
)

// N0067: a revocation tombstone is terminal; no record may extend it.
func TestN0067RecordAfterRevocationTombstoneIsRejected(t *testing.T) {
	genesis, chain, k1, attest, _ := liveChain(t)
	revoc, err := succession.BuildRevocation(k1, excDeployment, excIdentity, excTenant, 1, 1, 1000, attest, "signer-1")
	if err != nil {
		t.Fatal(err)
	}
	again, err := succession.BuildRevocation(k1, excDeployment, excIdentity, excTenant, 2, 1, 1000, attest, "signer-1")
	if err != nil {
		t.Fatal(err)
	}
	full := append(append([]succession.SuccessionRecord{}, chain...), revoc, again)
	if err := succession.VerifyChain(genesis, full, 0); !errors.Is(err, succession.ErrChainRevoked) {
		t.Fatalf("chain extended past a tombstone = %v, want ErrChainRevoked", err)
	}
}

// N0266: a validly signed record naming another identity is not part of the chain.
func TestN0266RecordForAnotherIdentityIsRejected(t *testing.T) {
	genesis, chain, k1, attest, _ := liveChain(t)
	other, err := succession.BuildRevocation(k1, excDeployment, "spiffe://d/other", excTenant, 1, 1, 1000, attest, "signer-1")
	if err != nil {
		t.Fatal(err)
	}
	full := append(append([]succession.SuccessionRecord{}, chain...), other)
	if err := succession.VerifyChain(genesis, full, 0); !errors.Is(err, succession.ErrChainAnchor) {
		t.Fatalf("foreign-identity record = %v, want ErrChainAnchor", err)
	}
}
