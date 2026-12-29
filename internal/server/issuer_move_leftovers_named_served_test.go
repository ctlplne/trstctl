// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/orchestrator"
)

// The list of what a move left behind names every certificate that revoking it takes, the
// ones that a renewal replaced included.
func TestServedTheListOfWhatAMoveLeftNamesEveryCertificateThatARevocationTakes(t *testing.T) {
	f := newCompromiseFixture(t, []string{"a.lab.test"}, map[string]string{"a.lab.test": "web"})
	// The site is renewed once by its first CA, as every site older than a few weeks was.
	f.renewWhenDue("a.lab.test")
	move := map[string]any{"authority_id": f.old.ID, "to_issuer": map[string]any{"source": "private", "id": f.next.ID}, "reason": "the contract ends"}
	var preview struct {
		Digest string `json:"digest"`
	}
	f.into(f.call(http.MethodPost, "/api/v1/lifecycle/issuer-moves/preview", move, http.StatusOK), &preview)
	move["preview_digest"] = preview.Digest
	id := f.id(f.call(http.MethodPost, "/api/v1/lifecycle/issuer-moves", move, http.StatusCreated))
	f.drain()
	var left struct {
		Certificates []struct {
			IdentityID string `json:"identity_id"`
			Serial     string `json:"serial"`
		} `json:"certificates"`
		Digest string `json:"digest"`
	}
	path := "/api/v1/lifecycle/issuer-moves/" + id
	f.into(f.call(http.MethodGet, path+"/leftovers", nil, http.StatusOK), &left)
	if len(left.Certificates) == 0 {
		t.Fatalf("leftovers: %+v", left)
	}
	reach, err := f.h.store.IdentityRevocationCertificates(t.Context(), f.h.tenant, left.Certificates[0].IdentityID, 100)
	if err != nil {
		t.Fatal(err)
	}
	f.call(http.MethodPost, path+"/revoke-leftovers", map[string]any{"digest": left.Digest}, http.StatusOK)
	for {
		dispatched, err := f.h.srv.outbox.DispatchOneScoped(t.Context(), f.h.srv.obHandler,
			orchestrator.DestinationScope{IncludePrefixes: []string{"revocation.publish"}})
		if err != nil {
			t.Fatal(err)
		}
		if !dispatched {
			break
		}
	}
	listed := map[string]bool{}
	for _, one := range left.Certificates {
		listed[one.Serial] = true
	}
	var revoked, unlisted []string
	for _, one := range reach {
		now, err := f.h.store.GetCertificateByFingerprint(t.Context(), f.h.tenant, one.Fingerprint)
		if err != nil {
			t.Fatal(err)
		}
		if now.Status != "revoked" {
			continue
		}
		revoked = append(revoked, now.Serial)
		if !listed[now.Serial] {
			unlisted = append(unlisted, now.Serial+" ("+one.Status+")")
		}
	}
	if len(revoked) < 2 {
		t.Fatalf("control: the identity has one certificate from before the renewal and one from after it, revoked %v", revoked)
	}
	if len(unlisted) > 0 {
		t.Errorf("the reviewed list and its digest name %d certificate; the command also revoked %v", len(left.Certificates), unlisted)
	}
}
