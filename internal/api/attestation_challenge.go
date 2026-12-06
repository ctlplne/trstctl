// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
)

// AttestationChallenge is a value the control plane issues for one attestation
// attempt (C0385). A node with a TPM passes
// SHA-256("trstctl-tpm-quote-v1" || 0x00 || uint32 length of the challenge ||
// challenge || the public key the credential is requested for) to TPM2_Quote
// as qualifyingData and sends the challenge back inside its quote envelope.
type AttestationChallenge struct {
	Method    string    `json:"method"`
	Challenge []byte    `json:"challenge"`
	ExpiresAt time.Time `json:"expires_at"`
}

// AttestationChallengeIssuer is implemented by an attested issuer that issues
// challenges. It writes nothing: a challenge authenticates itself.
type AttestationChallengeIssuer interface {
	IssueAttestationChallenge(ctx context.Context, tenantID, method string) (AttestationChallenge, error)
}

// ErrAttestationChallengeMethod is a challenge requested for a method that
// has no challenge step.
var ErrAttestationChallengeMethod = errors.New("attestation challenge: method has no challenge step")

type attestationChallengeRequestJSON struct {
	Method string `json:"method"`
}

func (a *API) issueAttestationChallenge(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	var wire attestationChallengeRequestJSON
	if err := decodeJSON(r, &wire); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	issuer, ok := a.attestedIssuer.(AttestationChallengeIssuer)
	if !ok || a.attestedIssuer == nil {
		a.writeError(w, ErrAttestedIssuanceUnavailable)
		return
	}
	challenge, err := issuer.IssueAttestationChallenge(r.Context(), tenantID, strings.TrimSpace(wire.Method))
	if errors.Is(err, ErrAttestationChallengeMethod) {
		a.writeError(w, errStatus(http.StatusBadRequest, "method must be tpm: it is the only attestation method with a challenge step"))
		return
	}
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, challenge)
}
