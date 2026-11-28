// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/crypto"
)

func TestAttestedProofKeyBindsJWTSigningInput(t *testing.T) {
	const tenantID = "11111111-1111-4111-8111-111111111111"
	for _, method := range []string{"k8s_sat", "gcp_iit"} {
		t.Run(method, func(t *testing.T) {
			attestation := attest.Attestation{Method: method, Subject: "workload"}
			first, err := attestedProofKey(tenantID, attestation, []byte("aGVhZGVy.cGF5bG9hZA.c2lnbmF0dXJl"))
			if err != nil {
				t.Fatal(err)
			}
			second, err := attestedProofKey(tenantID, attestation, []byte("aGVhZGVy.cGF5bG9hZA.YW5vdGhlci1zaWduYXR1cmU"))
			if err != nil {
				t.Fatal(err)
			}
			if first != second {
				t.Fatal("one verified JWT signing input allocated more than one proof slot")
			}
			changed, err := attestedProofKey(tenantID, attestation, []byte("aGVhZGVy.ZGlmZmVyZW50.c2lnbmF0dXJl"))
			if err != nil {
				t.Fatal(err)
			}
			if changed == first {
				t.Fatal("different verified JWT content reused a proof slot")
			}
		})
	}
}

func TestAttestedProofKeyPreservesExactPriorIdentity(t *testing.T) {
	const tenantID = "11111111-1111-4111-8111-111111111111"
	proof := []byte("aGVhZGVy.cGF5bG9hZA.c2lnbmF0dXJl")
	attestation := attest.Attestation{Method: "k8s_sat", Subject: "workload"}
	key, err := attestedProofKeyForIdentity(tenantID, attestation, crypto.SHA256Hex(proof))
	if err != nil {
		t.Fatal(err)
	}
	const priorKey = "attested-proof:v1:b595b4c0b1df0e81d2990f345d9c35e14d39328c5c763c70c5dc5c5689962801"
	if key != priorKey {
		t.Fatalf("existing certificate identity changed: %s", key)
	}
}
