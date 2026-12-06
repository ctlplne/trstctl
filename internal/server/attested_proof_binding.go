// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
)

// errAttestedProofBound is a static proof refused because its workload is
// already bound to another public key on this route.
var errAttestedProofBound = errors.New("attested proof refused: this workload's proof is already bound to a different public key")

// staticAttestationMethod reports the methods whose proof carries no server
// challenge: an instance document can be presented again by anyone who copied
// it, for as long as its age is accepted. A TPM quote is made over a challenge
// and the requested key (C0385), so it is not one of them.
func staticAttestationMethod(method string) bool {
	switch method {
	case "aws_iid", "azure_imds":
		return true
	}
	return false
}

// bindStaticAttestedProof binds an attested workload on one route to the first
// public key its static proof is used with (C0093). The real workload keeps
// minting with that key; a copied proof presented with another key mints
// nothing. Token methods (k8s_sat, gcp_iit, oidc) expire on their own and a
// TPM quote is bound by its challenge, so neither is bound here. The first
// presenter wins: these methods prove a document, not a live workload.
func bindStaticAttestedProof(ctx context.Context, st *store.Store, tenantID, route string, att attest.Attestation, publicKey []byte) error {
	if !staticAttestationMethod(att.Method) {
		return nil
	}
	if st == nil || att.Subject == "" || len(publicKey) == 0 {
		return fmt.Errorf("%w: the binding could not be checked", errAttestedProofBound)
	}
	wire, err := json.Marshal([]string{"attested-proof-binding-v1", tenantID, route, att.Method, att.Subject})
	if err != nil {
		return err
	}
	err = st.BindAttestedProof(ctx, tenantID, route, att.Method, crypto.SHA256Hex(wire), crypto.SHA256Hex(publicKey))
	if errors.Is(err, store.ErrAttestedProofBoundToAnotherKey) {
		return errAttestedProofBound
	}
	return err
}
