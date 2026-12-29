// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"
	"time"

	"trstctl.com/trstctl/internal/assurance"
	"trstctl.com/trstctl/internal/audit"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

func TestIssuanceDispatcherSeparatesRequestAndRecordingActors(t *testing.T) {
	h := newIssuanceDispatcherHarness(t)
	ctx := t.Context()
	owner, err := h.orch.CreateOwner(ctx, h.tenant, "service", "attribution-owner", "")
	if err != nil {
		t.Fatal(err)
	}
	ident, err := h.orch.CreateIdentity(ctx, h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: "attribution.served.test", OwnerID: owner.ID})
	if err != nil {
		t.Fatal(err)
	}

	execute := func(state orchestrator.State, subject, key, target string) {
		t.Helper()
		caller := events.ContextWithActor(ctx, events.Actor{Subject: subject})
		if err := h.orch.TransitionWithIdempotency(caller, h.tenant, ident.ID, state, "operator request", key); err != nil {
			t.Fatal(err)
		}
		pending := pendingOutboxByDestination(t, h, target)
		dispatchOutbox(t, h, 1)
		// Redelivery must keep the original receipt even when the caller
		// asking for the retry has a different identity.
		retry := events.ContextWithActor(ctx, events.Actor{Subject: "retry-reviewer"})
		if err := h.handler.Deliver(retry, orchestrator.Message{TenantID: h.tenant, Destination: pending.Destination, Payload: pending.Payload, IdempotencyKey: pending.IdempotencyKey}); err != nil {
			t.Fatal(err)
		}
	}
	execute(orchestrator.StateIssued, "certificate-applicant", "initial-request", "ca.issue")
	if err := h.orch.Transition(ctx, h.tenant, ident.ID, orchestrator.StateDeployed, "deployed"); err != nil {
		t.Fatal(err)
	}
	dispatchOutbox(t, h, 1)
	execute(orchestrator.StateRenewing, "renewal-operator", "renewal-request", "ca.renew")

	certs := dispatcherCertificates(t, h)
	if len(certs) != 2 {
		t.Fatalf("got %d certificates after issue, renewal and retries", len(certs))
	}
	want := map[string]string{"issue:transition:initial-request": "certificate-applicant", "renew:transition:renewal-request": "renewal-operator"}
	history := audit.NewService(h.log, nil, audit.WithPrivacyErasures(h.store))
	assembler := (&Server{orch: h.orch}).assuranceAssembler(h.store, history)
	recent, truncated, err := assembler.Recent(ctx, h.tenant, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil || truncated || len(recent) != 2 {
		t.Fatalf("got %d recent records, truncated=%v, err=%v", len(recent), truncated, err)
	}
	full, err := history.Search(ctx, audit.Query{TenantID: h.tenant})
	if err != nil {
		t.Fatal(err)
	}
	for _, cert := range certs {
		subject, ok := want[cert.IssuanceIdempotencyKey]
		if !ok {
			t.Fatalf("unexpected or repeated recording key %q", cert.IssuanceIdempotencyKey)
		}
		delete(want, cert.IssuanceIdempotencyKey)
		command, err := h.orch.CertificateIssuanceEvidence(ctx, h.tenant, cert)
		if err != nil {
			t.Fatal(err)
		}
		origin, found, err := h.log.EventByID(ctx, command.EventID)
		if err != nil || !found || origin.TenantID != h.tenant || origin.Actor == nil || origin.Actor.Subject != subject {
			t.Fatalf("expected retained request by %s, found=%v, error=%v", subject, found, err)
		}
		single, err := assembler.Record(ctx, h.tenant, cert.ID)
		if err != nil {
			t.Fatal(err)
		}
		check := func(r assurance.Record, kind string) {
			t.Helper()
			var origins int
			for _, ref := range r.Audit {
				if ref.Sequence == 0 || ref.Sequence > uint64(len(full)) || ref.Hash == "" || full[ref.Sequence-1].ID != ref.EventID || full[ref.Sequence-1].Hash != ref.Hash {
					t.Fatalf("invalid audit reference in %s record", kind)
				}
				if ref.Type == "identity.issued" || ref.Type == "identity.renewing" {
					if ref.EventID != origin.ID {
						t.Errorf("%s links a different transition for %s", kind, subject)
					}
					origins++
				}
			}
			if origins != 1 {
				t.Errorf("%s record cites %d issuance transitions for %s, want one", kind, origins, subject)
			}
		}
		check(single, "individual")
		matched := false
		for _, record := range recent {
			if record.Credential.Fingerprint == cert.Fingerprint {
				check(record, "batch")
				matched = true
			}
		}
		if !matched {
			t.Fatal("certificate missing from recent records")
		}
	}
	count := 0
	if err := h.log.Replay(ctx, 0, func(ev events.Event) error {
		if ev.Type == "certificate.recorded" && ev.TenantID == h.tenant {
			count++
			if ev.Actor == nil || ev.Actor.Subject != "trstctl:issuance-worker" || len(ev.Actor.Roles) != 1 || ev.Actor.Roles[0] != "worker" {
				t.Errorf("certificate recording %d lacks the issuance worker actor", count)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("got %d recording events after retries, want 2", count)
	}
}
