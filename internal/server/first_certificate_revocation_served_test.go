// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

// A certificate that a host agent had signed must be answered by its own OCSP and
// CRL addresses the moment the agent holds it. The control plane did not ask for
// the responder or the first list on this path, so a client that checked the
// certificate right after the first delivery got "try later" and a 404 until a
// later renewal or the hourly sweep did the work.
func TestServedFirstHostCertificateIsAnsweredByItsOwnRevocationAddresses(t *testing.T) {
	ctx := context.Background()
	h := newRoleHarness(t, []string{mtls.AgentRoleHost}, agentJobKindEndpointRenew)
	seedRenewalJob(t, ctx, h, "renew:first-revocation", []string{"first.example.test"})
	job := claimOneRenewal(t, ctx, h)
	key, err := crypto.GenerateHostSubjectKey("first.example.test", []string{"first.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	resp, err := h.client.SignJobCSR(ctx, &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: key.CSRDER})
	if err != nil {
		t.Fatalf("sign job csr: %v", err)
	}
	cert, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, resp.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}

	assertPublicCertificateOCSPFor(t, h.servedHarness, h.srv.caCertDER, cert.Serial, "good")
	crlStatus, crlDER := secretsReq(t, h.servedHarness, http.MethodGet, "/crl/"+h.tenant+".crl", "", nil)
	if crlStatus != http.StatusOK {
		t.Fatalf("the certificate's CRL address answered HTTP %d right after the first certificate, want 200", crlStatus)
	}
	if _, err := crypto.ParseCRL(crlDER, h.srv.caCertDER); err != nil {
		t.Fatalf("the first CRL does not parse and verify: %v", err)
	}
}
