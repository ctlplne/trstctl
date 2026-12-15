// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/authz"
)

type browserIdentitySession struct {
	PAMService
	reads int
}

func (b *browserIdentitySession) GetPAMSession(_ context.Context, tenant, session string) (PAMSession, error) {
	b.reads++
	if tenant != "lab" || session != "grant" {
		return PAMSession{}, ErrPAMRejected
	}
	return PAMSession{ID: session, RequestedBy: "applicant", Subject: "applicant", Attestation: &attest.Attestation{Method: PAMPersonalMethod}}, nil
}

func TestPAMBrowserPersonalRoutesRequireInteractiveIdentity(t *testing.T) {
	store := &browserIdentitySession{}
	a := &API{pam: store}
	routes := a.pamBrowserRoutes()
	if len(routes) < 7 {
		t.Fatal("missing gateway controls")
	}
	for _, route := range routes {
		t.Run(route.opID, func(t *testing.T) {
			// Gateway operations must establish the correct identity before
			// resolving cached results or passing any input to a terminal.
			p := authz.Principal{TenantID: "lab", Subject: "applicant", TokenID: "automation", AuthTime: time.Now()}
			ctx := context.WithValue(t.Context(), principalCtxKey, p)
			req := httptest.NewRequestWithContext(ctx, route.method, "/session", nil)
			req.SetPathValue("id", "grant")
			w := httptest.NewRecorder()
			previous := store.reads
			route.handler(w, req)
			if w.Code != http.StatusForbidden || store.reads != previous+1 {
				t.Fatalf("expected an interactive identity check before dispatch, status %d, checks %d", w.Code, store.reads-previous)
			}
		})
	}
}
