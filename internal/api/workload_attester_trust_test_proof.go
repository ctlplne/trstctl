// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/base64"
	"net/http"

	googleuuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/store"
)

// Testing a trust source reads one proof against it and says what it shows or why
// it is refused. Nothing is issued, recorded or used up, so a source can be tried
// before workloads depend on it, also while it is switched off.

// TrustSourceTester verifies a proof against exactly one trust source.
type TrustSourceTester func(ctx context.Context, tenantID string, source store.WorkloadAttesterTrustSource, proof []byte) (attest.Attestation, error)

// WithTrustSourceTester wires the proof verifiers of the served issuance.
func WithTrustSourceTester(test TrustSourceTester) Option {
	return func(c *config) { c.trustSourceTester = test }
}

type workloadAttesterTrustSourceTestRequest struct {
	PayloadBase64 secretJSONBytes `json:"payload_base64"`
}

type workloadAttesterTrustSourceTestResult struct {
	Accepted  bool     `json:"accepted"`
	Subject   string   `json:"subject"`
	Selectors []string `json:"selectors"`
	Reason    string   `json:"reason"`
}

func (a *API) testWorkloadAttesterTrustSource(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.store == nil || a.trustSourceTester == nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "testing trust sources is not available"))
		return
	}
	id := r.PathValue("id")
	if _, err := googleuuid.Parse(id); err != nil {
		a.writeError(w, errStatus(http.StatusNotFound, "trust source not found"))
		return
	}
	var req workloadAttesterTrustSourceTestRequest
	defer req.PayloadBase64.wipe()
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	proof := make([]byte, base64.StdEncoding.DecodedLen(len(req.PayloadBase64)))
	defer secret.Wipe(proof)
	n, err := base64.StdEncoding.Decode(proof, req.PayloadBase64)
	if err != nil || n == 0 {
		a.writeError(w, errStatus(http.StatusBadRequest, "payload_base64 must be non-empty standard base64"))
		return
	}
	source, err := a.store.GetWorkloadAttesterTrustSource(r.Context(), tenantID, id)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if source.Method == "tpm" {
		a.writeError(w, errStatus(http.StatusUnprocessableEntity, "a TPM quote answers a challenge that is used up by reading it: test it by issuing an identity"))
		return
	}
	out := workloadAttesterTrustSourceTestResult{Selectors: []string{}}
	att, err := a.trustSourceTester(r.Context(), tenantID, source, proof[:n])
	if err != nil {
		out.Reason = err.Error()
	} else {
		out.Accepted, out.Subject = true, att.Subject
		out.Selectors = append(out.Selectors, att.Selectors...)
	}
	a.writeJSON(w, http.StatusOK, out)
}
