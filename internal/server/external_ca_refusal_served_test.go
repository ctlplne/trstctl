// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/config"
)

// refusingCA answers every order with one HTTP status.
type refusingCA struct{ status int }

func (refusingCA) Name() string { return "refusing" }

func (c refusingCA) Issue(context.Context, ca.IssueRequest) (ca.Certificate, error) {
	return ca.Certificate{}, ca.Refusal(c.status, "the policy does not allow this name")
}

// A CA's refusal answers as a refusal with its words; only what waiting can change is
// reported as pending or as an upstream failure.
func TestServedExternalCARefusalIsNotReportedAsPending(t *testing.T) {
	for _, tc := range []struct {
		name         string
		status, want int
	}{
		{"policy-refusal", http.StatusForbidden, http.StatusUnprocessableEntity},
		{"temporary-outage", http.StatusServiceUnavailable, http.StatusBadGateway},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, want := tc.status, tc.want
			h := newServedHarness(t, config.Protocols{}, func(d *Deps) {
				d.ExternalCAs = []ExternalCA{{ID: "refusing", Type: "smallstep", TenantID: servedTestTenant, CA: refusingCA{status}}}
			})
			registerServedTenant(t, h, "refusing external CA")
			token := seedScopedToken(t, h.store, h.tenant, "issuers:read", "certs:issue")
			startServedExternalCADispatcher(t, h)
			got, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/external-cas/refusing/issue", token, "refused-order",
				externalCAIssueRequestBody(t, "no.served.test"))
			if got != want || !bytes.Contains(body, []byte("the policy does not allow this name")) ||
				status == http.StatusForbidden && bytes.Contains(body, []byte("pending")) {
				t.Fatalf("CA answered %d: got %d %s", status, got, body)
			}
		})
	}
}
