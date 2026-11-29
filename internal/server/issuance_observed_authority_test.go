// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

type observedAuthorityAdmission struct {
	req editionseam.AdmissionRequest
}

func (a *observedAuthorityAdmission) Admit(_ context.Context, req editionseam.AdmissionRequest) (editionseam.AdmissionDecision, error) {
	a.req = req
	if len(req.ObservedInputs) != 0 {
		return editionseam.AllowAdmission(), nil
	}
	return editionseam.AdmissionDecision{Reason: "observed state authority is not established"}, nil
}

func TestIssuanceAdmissionRequiresServerEstablishedObservedAuthority(t *testing.T) {
	hook := &observedAuthorityAdmission{}
	d := issuanceDispatcher{admission: hook}
	ident := store.Identity{
		ID: "10000000-0000-4000-8000-000000000531", Kind: store.KindX509Certificate,
		Attributes: json.RawMessage(`{"observed_state_inputs":[{"authority_id":"other-authority"}]}`),
	}
	for _, operation := range []string{"issue", "renew"} {
		message := orchestrator.Message{TenantID: "10000000-0000-4000-8000-000000000532", IdempotencyKey: operation}
		trigger := transitionTrigger{IdentityID: ident.ID}
		err := d.admitIssuance(t.Context(), message, trigger, ident, operation)
		if err == nil || !strings.Contains(err.Error(), "observed state authority is not established") {
			t.Fatalf("%s admission = %v, want refusal without server authority", operation, err)
		}
		if len(hook.req.ObservedInputs) != 0 || hook.req.TenantID != message.TenantID || hook.req.Operation != operation {
			t.Fatalf("%s admission request used unestablished authority: %+v", operation, hook.req)
		}
	}
}
