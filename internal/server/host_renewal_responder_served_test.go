// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// Real enrollment, CA outbox, host job, CSR, signature and certificate history.
// The host's signed verification report is a fixture. It proves no live listener.
func TestServedHostRenewalPreservesCertificateResponder(t *testing.T) {
	for _, scenario := range []string{"selected", "unselected", "changed_after_claim"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := t.Context()
			h, _, id := servedHostRevocationFixture(t)
			admin := seedScopedTokenSubject(t, h.store, h.tenant, "mail-operator", "*")
			original, err := h.store.GetIdentity(ctx, h.tenant, id)
			if err != nil {
				t.Fatal(err)
			}
			assign := func(cert store.Certificate, name string) string {
				t.Helper()
				person := servedCreateID(t, h.servedHarness, admin, "create-"+name, "/api/v1/owners", map[string]string{"kind": "user", "name": name})
				code, _ := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/ownership/assignments", admin, "assign-"+name, map[string]any{
					"owner_id": person, "inventory_ids": []string{"certificate/" + cert.ID}, "reason": "Assign responsibility for mail certificate expiry.",
				})
				if code != http.StatusOK {
					t.Fatalf("assignment HTTP %d", code)
				}
				return person
			}
			sign := func(job transport.ClaimedJob, expectDrift bool) store.Certificate {
				t.Helper()
				key, err := crypto.GenerateHostSubjectKey(original.Name, []string{original.Name})
				if err != nil {
					t.Fatal(err)
				}
				defer key.Destroy()
				request := &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: key.CSRDER}
				resp, err := h.client.SignJobCSR(ctx, request)
				if expectDrift {
					if resp != nil || status.Code(err) != codes.FailedPrecondition {
						t.Fatalf("responder changed after claim, expected fresh review before signing, signed=%t status=%s", resp != nil, status.Code(err))
					}
					return store.Certificate{}
				}
				if err != nil {
					t.Fatal(err)
				}
				repeat, err := h.client.SignJobCSR(ctx, request)
				if err != nil || repeat.Fingerprint != resp.Fingerprint {
					t.Fatalf("same host request did not replay the exact certificate: %v", err)
				}
				cert, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, resp.Fingerprint)
				if err != nil || cert.KeyOrigin != "host_agent" {
					t.Fatalf("host key origin=%q err=%v", cert.KeyOrigin, err)
				}
				fixture := hostRotationResultFixture{h: h, job: job, fingerprint: resp.Fingerprint}
				if result, err := h.client.ReportJobResult(ctx, fixture.report(t, transport.JobOutcomeVerified)); err != nil || !result.Accepted {
					t.Fatalf("host result: %v", err)
				}
				return cert
			}
			leaf := sign(claimOneRenewal(t, ctx, h), false)
			if leaf.OwnerID == nil || *leaf.OwnerID != original.OwnerID {
				t.Fatal("initial confirmation must start with the application owner")
			}
			person := assign(leaf, "primary")
			for _, round := range []string{"first", "second"} {
				path := "/api/v1/identities/" + id + "/transitions"
				body := map[string]any{"to": "renewing", "reason": "rotate the mail certificate"}
				if scenario != "unselected" {
					body["selected_certificate_id"] = leaf.ID
					code, raw := secretsReq(t, h.servedHarness, http.MethodPost, path+"/preview", admin, body)
					var plan struct {
						Ready       bool
						Version     uint64                           `json:"expected_version"`
						Fingerprint string                           `json:"request_fingerprint"`
						Selected    store.ReviewedCertificateRenewal `json:"selected_renewal"`
					}
					if code != http.StatusOK || json.Unmarshal(raw, &plan) != nil || !plan.Ready || plan.Selected.CertificateOwnerID != person || plan.Selected.OwnerID != original.OwnerID || plan.Selected.Fingerprint != leaf.Fingerprint {
						t.Fatalf("host renewal review did not bind the certificate and both owners, HTTP %d", code)
					}
					body["expected_version"] = plan.Version
					body["preview_fingerprint"] = plan.Fingerprint
				}
				code, _ := secretsReqKey(t, h.servedHarness, http.MethodPost, path, admin, "renew-"+round, body)
				if code != http.StatusOK {
					t.Fatalf("renewal HTTP %d", code)
				}
				if ok, err := h.srv.outbox.DispatchOneScoped(ctx, h.srv.obHandler, orchestrator.DestinationScope{IncludePrefixes: []string{"ca.renew"}}); err != nil || !ok {
					t.Fatalf("dispatch renewal %t: %v", ok, err)
				}
				job := claimOneRenewal(t, ctx, h)
				if scenario == "changed_after_claim" {
					backup := assign(leaf, "backup")
					sign(job, true)
					current, ok, err := h.store.LatestActiveIdentityCertificate(ctx, h.tenant, id)
					if err != nil || !ok || current.ID != leaf.ID || current.OwnerID == nil || *current.OwnerID != backup {
						t.Fatalf("stale job changed the assigned predecessor: %v", err)
					}
					return
				}
				next := sign(job, false)
				if next.ReplacesID == nil || *next.ReplacesID != leaf.ID || next.Fingerprint == leaf.Fingerprint {
					t.Fatalf("%s host renewal lost its predecessor", round)
				}
				if next.OwnerID == nil || *next.OwnerID != person {
					t.Fatalf("%s host renewal lost the certificate responder", round)
				}
				current, err := h.store.GetIdentity(ctx, h.tenant, id)
				if err != nil || current.OwnerID != original.OwnerID || current.Status != "deployed" {
					t.Fatalf("application ownership or delivery state changed: %v", err)
				}
				leaf = next
			}
		})
	}
}
