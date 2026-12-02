// SPDX-License-Identifier: BUSL-1.1
//go:build integration

package conformance

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/orchestrator"
	eereconcile "trstctl.com/trstctl/internal/reconcile"
	"trstctl.com/trstctl/internal/reconcile/canon"
	"trstctl.com/trstctl/internal/reconcile/canon/reducers"
	"trstctl.com/trstctl/internal/reconcile/digest"
	"trstctl.com/trstctl/internal/reconcile/quarantine"
	"trstctl.com/trstctl/internal/reconcile/rounds"
	"trstctl.com/trstctl/internal/reconcile/witness"
)

func TestE2E_NamedRecordWitnessRecordsScopedQuarantine(t *testing.T) {
	h := newE2EHarness(t)
	const stableID = "team/token=rotation"
	key := canon.RecordKey{TenantID: h.tenant, RecordType: canon.RecordTypeKey, StableID: stableID}
	generatedAt := time.Now().UTC().Unix()
	buildPlane := func(authorityID, status string) e2ePlaneState {
		t.Helper()
		set, err := canon.ReduceTenant(canon.SpecVersionV1, h.tenant, []canon.ObservedRecord{{
			TenantID: h.tenant, RecordType: canon.RecordTypeKey,
			Key: &canon.KeyIdentity{LogicalID: stableID}, Status: status,
			Provenance: canon.Provenance{AuthorityID: authorityID, NativeID: "keys/" + stableID},
			Attributes: map[string]canon.Value{"label": canon.String("application signing")},
		}})
		if err != nil {
			t.Fatal(err)
		}
		built, err := digest.Build(digest.BuildRequest{
			Set: set, AuthorityID: authorityID,
			Watermark:   digest.Watermark{Position: authorityID + "-1", ObservedAt: generatedAt},
			GeneratedAt: generatedAt,
		})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := digest.Sign(h.ctx, h.client, built.Body, "")
		if err != nil {
			t.Fatal(err)
		}
		return e2ePlaneState{authorityID: authorityID, set: set, tree: built.Tree, signed: signed}
	}
	left := buildPlane(e2eVault, canon.StatusActive)
	right := buildPlane(e2eKMS, canon.StatusDisabled)
	body, err := witness.Build(witness.BuildRequest{
		RoundID: "named-record-round", TenantID: h.tenant, SpecVersion: canon.SpecVersionV1,
		Left: e2eWitnessPlane(left), Right: e2eWitnessPlane(right), GeneratedAt: generatedAt,
		PolicyViolations: []witness.PolicyViolation{{
			AuthorityID: e2eVault, RecordKey: key, RuleID: "active-only",
			PolicySetHash: left.signed.Body.PostureSummary.PolicySetHash,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := witness.Sign(h.ctx, h.client, body, "")
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := witness.EvidenceFromSignedWitness(signed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.recorder.RecordWitness(h.ctx, "named-record:"+body.WitnessID, evidence, left.signed, right.signed); err != nil {
		t.Fatal(err)
	}
	if got := countEventsOfType(t, h.log, witness.EventTypeWitnessRecorded); got != 1 {
		t.Fatalf("recorded witnesses = %d, want 1", got)
	}
	decision, err := h.quarantineMgr.ObserveWitness(h.ctx, "named-record-quarantine:"+body.WitnessID, evidence)
	if err != nil {
		t.Fatal(err)
	}
	if !decision.Entered || decision.TenantID != h.tenant || decision.AuthorityID != e2eVault || decision.WitnessID != body.WitnessID {
		t.Fatalf("scoped quarantine decision = %+v", decision)
	}
	if got := countEventsOfType(t, h.log, quarantine.EventTypeEntered); got != 1 {
		t.Fatalf("quarantine entries = %d, want 1", got)
	}
	for _, tc := range []struct {
		tenant string
		allow  bool
	}{{h.tenant, false}, {"88888888-8888-8888-8888-888888888888", true}} {
		admission, err := h.quarantineMgr.Admit(h.ctx, editionseam.AdmissionRequest{
			TenantID: tc.tenant, Operation: "issue", IdentityID: stableID,
			IdempotencyKey: "named-record-admission-" + tc.tenant,
			ObservedInputs: []editionseam.ObservedStateInput{{AuthorityID: e2eVault, RecordKey: stableID, Source: "policy"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if admission.Allowed != tc.allow {
			t.Fatalf("tenant %s admission = %+v, want allowed=%t", tc.tenant, admission, tc.allow)
		}
	}
	if err := witness.VerifyOffline(witness.OfflineVerifyRequest{
		Evidence: evidence, Digests: []digest.SignedDigest{left.signed, right.signed},
		TrustedDigestKeys: e2eDigestTrust([]digest.SignedDigest{left.signed, right.signed}),
		TrustedWitnessKeys: map[string]crypto.PublicKey{
			signed.KeyID: {Algorithm: signed.Algorithm, DER: append([]byte(nil), signed.PublicKeyDER...)},
		},
	}); err != nil {
		t.Fatalf("offline witness verification: %v", err)
	}
}

type namedRecordReducer struct {
	authorityID string
	tenantID    string
	set         canon.Set
}

func (r namedRecordReducer) Observe(_ context.Context, tenantID string) (reducers.Observation, error) {
	if tenantID != r.tenantID {
		return reducers.Observation{}, canon.ErrTenantScope
	}
	return reducers.Observation{
		AuthorityID: r.authorityID, TenantID: tenantID, Set: r.set,
		Watermark: reducers.Watermark{Mode: reducers.ModePoll, Position: r.authorityID + "-1", ObservedAt: time.Now().UTC()},
	}, nil
}

func TestE2E_NamedRecordRuntimeRecordsScopedWitness(t *testing.T) {
	h := newE2EHarness(t)
	const stableID = "team/token=rotation"
	makeSet := func(authorityID, status string) canon.Set {
		t.Helper()
		set, err := canon.ReduceTenant(canon.SpecVersionV1, h.tenant, []canon.ObservedRecord{{
			TenantID: h.tenant, RecordType: canon.RecordTypeX509Certificate, StableID: stableID,
			Status: status, Provenance: canon.Provenance{AuthorityID: authorityID, NativeID: "objects/" + stableID},
			Attributes: map[string]canon.Value{"label": canon.String("application signing")},
		}})
		if err != nil {
			t.Fatal(err)
		}
		return set
	}
	rt, err := eereconcile.NewRuntime(eereconcile.RuntimeConfig{
		Store: h.store, Log: h.log, Idempotency: orchestrator.NewIdempotency(h.store),
		Signer: e2eSignerProvider{client: h.client},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Schedules: []rounds.Config{{
			TenantID: h.tenant, Cadence: time.Second, Liveness: time.Hour,
			Planes: []rounds.PlaneConfig{{AuthorityID: e2eVault, Liveness: time.Hour}, {AuthorityID: e2eKMS, Liveness: time.Hour}},
		}},
		RoundInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []namedRecordReducer{
		{authorityID: e2eVault, tenantID: h.tenant, set: makeSet(e2eVault, canon.StatusActive)},
		{authorityID: e2eKMS, tenantID: h.tenant, set: makeSet(e2eKMS, canon.StatusRevoked)},
	} {
		if err := rt.Reducers.Register(source.authorityID, source); err != nil {
			t.Fatal(err)
		}
	}
	if len(rt.BackgroundWorkers) != 1 {
		t.Fatalf("background workers = %d, want 1", len(rt.BackgroundWorkers))
	}
	workerCtx, cancel := context.WithCancel(h.ctx)
	done := make(chan error, 1)
	go func() { done <- rt.BackgroundWorkers[0].Run(workerCtx) }()
	deadline := time.Now().Add(60 * time.Second)
	for {
		witnesses := countEventsOfType(t, h.log, witness.EventTypeWitnessRecorded)
		entries := countEventsOfType(t, h.log, quarantine.EventTypeEntered)
		open, stateErr := rt.QuarantineState.HasOpenTenantQuarantine(h.ctx, h.tenant)
		if stateErr != nil {
			cancel()
			<-done
			t.Fatalf("runtime quarantine admission state unavailable: %v", stateErr)
		}
		if witnesses > 0 && entries > 0 && open {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			<-done
			t.Fatalf("runtime witness recording and quarantine admission did not complete: witnesses=%d entries=%d admission_open=%t", witnesses, entries, open)
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done
	recorded := firstWitnessRecorded(t, h.log)
	found := false
	for _, entry := range recorded.Evidence.Body.Entries {
		if entry.RecordKey.StableID == stableID && entry.Class == witness.ClassAttributeConflict {
			found = true
		}
	}
	if !found {
		t.Fatalf("recorded witness omitted named record: %+v", recorded.Evidence.Body.Entries)
	}
	for _, tc := range []struct {
		tenant string
		allow  bool
	}{{h.tenant, false}, {"88888888-8888-8888-8888-888888888888", true}} {
		decision, err := rt.IssuanceAdmission.Admit(h.ctx, editionseam.AdmissionRequest{
			TenantID: tc.tenant, Operation: "issue", IdentityID: stableID,
			IdempotencyKey: "named-runtime-admission-" + tc.tenant,
			ObservedInputs: []editionseam.ObservedStateInput{{AuthorityID: e2eVault, RecordKey: stableID, Source: "policy"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if decision.Allowed != tc.allow {
			t.Fatalf("tenant %s admission = %+v, want allowed=%t", tc.tenant, decision, tc.allow)
		}
	}
}
