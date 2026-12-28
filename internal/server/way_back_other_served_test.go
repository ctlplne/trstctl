// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// renewWhenDue lets the certificate that the site serves fall due, lets the scheduler and
// the host do their work, and checks that the authority of before renewed it.
func (f *compromiseFixture) renewWhenDue(name string) {
	f.t.Helper()
	ctx := f.t.Context()
	served := func() store.Certificate {
		f.t.Helper()
		res, err := tlsprobe.Probe(ctx, f.addresses[name], tlsprobe.WithServerName(name))
		if err != nil || len(res.PeerCertificates) == 0 {
			f.t.Fatalf("%s: %v", name, err)
		}
		info, err := certinfo.Inspect(res.PeerCertificates[0])
		if err != nil {
			f.t.Fatal(err)
		}
		certificate, err := f.h.store.GetCertificateByFingerprint(ctx, f.h.tenant, info.SHA256Fingerprint)
		if err != nil {
			f.t.Fatal(err)
		}
		return certificate
	}
	before := served()
	f.h.srv.lifecycleRenewBefore = time.Hour
	if queued, err := f.h.srv.runLifecycleOnceAt(ctx, before.NotAfter.Add(-30*time.Minute)); err != nil || queued == 0 {
		f.t.Fatalf("%s is not renewed after the way back: queued=%d err=%v", name, queued, err)
	}
	for {
		dispatched, err := f.h.srv.outbox.DispatchOneScoped(ctx, f.h.srv.obHandler,
			orchestrator.DestinationScope{IncludePrefixes: []string{"ca.renew"}})
		if err != nil {
			f.t.Fatal(err)
		}
		if !dispatched {
			break
		}
	}
	f.drain()
	after := served()
	if after.Fingerprint == before.Fingerprint || after.Issuer != before.Issuer {
		f.t.Fatalf("%s: renewed by %q (was %q), same certificate: %v", name, after.Issuer, before.Issuer, after.Fingerprint == before.Fingerprint)
	}
	if got, err := f.issuedBy(ctx, name); err != nil || got != f.old.ID {
		f.t.Fatalf("%s is served by %s (%v), want the authority of before", name, got, err)
	}
}

// A group of a CA replacement that is taken back keeps being renewed by the CA it went
// back to, and so does a site that was handed over and taken back.
func TestServedEveryOtherWayBackKeepsTheSiteRenewed(t *testing.T) {
	t.Run("group of a CA replacement taken back", func(t *testing.T) {
		f := newCompromiseFixture(t, []string{"a.lab.test", "d.lab.test"}, map[string]string{"a.lab.test": "web", "d.lab.test": "payments"})
		var run compromiseRunView
		step := func(action string, body map[string]any) {
			t.Helper()
			f.call(http.MethodPost, "/api/v1/incidents/fleet-reissuance-runs/"+run.ID+"/"+action, body, http.StatusOK)
			f.drain()
			f.into(f.call(http.MethodGet, "/api/v1/incidents/fleet-reissuance-runs/"+run.ID, nil, http.StatusOK), &run)
		}
		f.into(f.call(http.MethodPost, "/api/v1/incidents/fleet-reissuance-runs", map[string]any{"issuer_id": f.old.ID,
			"replacement_authority_id": f.next.ID, "mode": "live", "reason": "the key was copied", "group_by": "owner",
			"confirm_groups": true}, http.StatusCreated), &run)
		f.drain()
		f.into(f.call(http.MethodGet, "/api/v1/incidents/fleet-reissuance-runs/"+run.ID, nil, http.StatusOK), &run)
		group := run.AwaitingConfirmation
		step("resume", map[string]any{"reason": "go on"})
		var moved []string
		for _, site := range run.Sites {
			if site.Group == group {
				moved = append(moved, site.Name)
			}
		}
		step("take-back", map[string]any{"group": group, "reason": "an old client fails"})
		if len(moved) != 1 || !slices.Contains(f.sites, moved[0]) {
			t.Fatalf("the group %q holds %v: %+v", group, moved, run.Sites)
		}
		f.renewWhenDue(moved[0])
	})
	t.Run("handed over and taken back", func(t *testing.T) {
		f := newCompromiseFixture(t, []string{"a.lab.test"}, map[string]string{"a.lab.test": "web"})
		identities, err := f.h.store.ListIdentities(t.Context(), f.h.tenant)
		if err != nil || len(identities) != 1 {
			t.Fatalf("identities: %+v %v", identities, err)
		}
		ids := []string{identities[0].ID}
		f.call(http.MethodPost, "/api/v1/identities/hand-over", map[string]any{"identity_ids": ids, "handed_to": "Edge platform team"}, http.StatusOK)
		f.drain()
		f.call(http.MethodPost, "/api/v1/identities/take-back", map[string]any{"identity_ids": ids}, http.StatusOK)
		f.drain()
		f.renewWhenDue("a.lab.test")
	})
}

// What is left of a move is revoked as one reviewed step, with a result for each certificate,
// and a certificate that the CA would not revoke is listed.
func TestServedIssuerMoveRevokesWhatIsLeftAsOneStep(t *testing.T) {
	f := newCompromiseFixture(t, []string{"a.lab.test", "d.lab.test"}, map[string]string{"a.lab.test": "web", "d.lab.test": "web"})
	move := map[string]any{"authority_id": f.old.ID, "to_issuer": map[string]any{"source": "private", "id": f.next.ID}, "reason": "the contract ends"}
	var preview struct {
		Digest string `json:"digest"`
	}
	f.into(f.call(http.MethodPost, "/api/v1/lifecycle/issuer-moves/preview", move, http.StatusOK), &preview)
	move["preview_digest"] = preview.Digest
	id := f.id(f.call(http.MethodPost, "/api/v1/lifecycle/issuer-moves", move, http.StatusCreated))
	f.drain()
	f.assertServing(f.sites...)

	var left struct {
		Certificates []struct {
			IdentityID string `json:"identity_id"`
			Serial     string `json:"serial"`
		} `json:"certificates"`
		Refused []struct {
			Serial string `json:"serial"`
			Answer string `json:"answer"`
		} `json:"refused"`
		Digest string `json:"digest"`
	}
	path := "/api/v1/lifecycle/issuer-moves/" + id
	f.into(f.call(http.MethodGet, path+"/leftovers", nil, http.StatusOK), &left)
	if len(left.Certificates) != 2 || len(left.Refused) != 0 {
		t.Fatalf("leftovers: %+v", left)
	}
	old, found, err := f.h.store.LatestActiveIdentityCertificate(t.Context(), f.h.tenant, left.Certificates[0].IdentityID)
	if err != nil || !found {
		t.Fatalf("the leftover certificate: %v", err)
	}
	f.call(http.MethodPost, path+"/revoke-leftovers", map[string]any{"digest": "sha256:other"}, http.StatusConflict)
	var result struct {
		Results []struct {
			Serial string `json:"serial"`
			Status string `json:"status"`
		} `json:"results"`
	}
	f.into(f.call(http.MethodPost, path+"/revoke-leftovers", map[string]any{"digest": left.Digest}, http.StatusOK), &result)
	if len(result.Results) != 2 || result.Results[0].Status != "revoked" || result.Results[1].Status != "revoked" {
		t.Fatalf("results: %+v", result)
	}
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
	certificate, err := f.h.store.GetCertificateByFingerprint(t.Context(), f.h.tenant, old.Fingerprint)
	if err != nil || certificate.Status != "revoked" {
		t.Fatalf("the leftover certificate: %+v %v", certificate, err)
	}
	// The CA's refusal arrives through the same record that the delivery of a revocation writes.
	if err := f.h.srv.orch.RecordExternalCAOrderNoted(t.Context(), f.h.tenant, projections.ExternalCAOrderNoted{AuthorityID: "contract-ca",
		OperationKey: store.ExternalCARevocationKey(certificate.Fingerprint), Kind: store.ExternalCARevocationRefused,
		Detail: "the CA answered HTTP 403: not yours to revoke", Serial: certificate.Serial}, nil); err != nil {
		t.Fatal(err)
	}
	f.into(f.call(http.MethodGet, path+"/leftovers", nil, http.StatusOK), &left)
	if len(left.Certificates) != 0 || len(left.Refused) != 1 || left.Refused[0].Serial != certificate.Serial {
		t.Fatalf("after revocation: %+v", left)
	}
}
