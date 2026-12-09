// SPDX-License-Identifier: BUSL-1.1

package background

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/eventstest/serving"
	coreorch "trstctl.com/trstctl/internal/orchestrator"
	succapi "trstctl.com/trstctl/internal/succession/api"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/succession"
	// The installed signer and control plane attach this PCAS event catalog.
	_ "trstctl.com/trstctl/internal/succession/orchestrator"
	"trstctl.com/trstctl/internal/succession/retirement"
	pcasstore "trstctl.com/trstctl/internal/succession/store"
)

var retirementDB = serving.Databases{ExtraMigrations: []fs.FS{pcasstore.MigrationsFS()}}

func TestMain(m *testing.M) { os.Exit(retirementDB.Run(m)) }

func TestRetirementWorkerUsesTenantBoundPredecessorForLegacyBlankPolicy(t *testing.T) {
	policy := pcasstore.RetirementPolicy{IdentityID: "spiffe://qa.local/db", PredecessorEpoch: 0}
	want := succession.TenantKeyHandle("tenant-a", policy.IdentityID, 0)
	handle, err := retirementPredecessorHandle("tenant-a", policy)
	if err != nil || handle != want {
		t.Fatalf("blank legacy policy resolved to %q, err=%v; want %q", handle, err, want)
	}
	policy.PredecessorHandle = succession.TenantKeyHandle("tenant-b", policy.IdentityID, 0)
	if _, err := retirementPredecessorHandle("tenant-a", policy); err == nil {
		t.Fatal("worker accepted another tenant's predecessor handle")
	}
}

func TestRetirementWorkerKeepsPolicyBoundedTenantEvidenceAcrossColdRestart(t *testing.T) {
	ctx := t.Context()
	cfg := config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()}
	log, err := eventstest.OpenFixture(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := log.Close(); err != nil {
			t.Error(err)
		}
	}()
	appendFact := func(tenantID, eventType string, payload any) events.Event {
		t.Helper()
		data, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		ev, err := log.Append(ctx, events.Event{TenantID: tenantID, Type: eventType, Data: data})
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}
	rpKey, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	roster, err := json.Marshal([]map[string]any{{"relying_party": "rp-a", "public_der": rpKey.Public().DER}})
	if err != nil {
		t.Fatal(err)
	}
	policies := []pcasstore.RetirementPolicy{
		{IdentityID: "identity-a", PredecessorEpoch: 2, Status: "active", RosterJSON: roster},
		{IdentityID: "identity-retired", PredecessorEpoch: 3, Status: "retired"},
	}
	sig, err := retirement.SignAck(rpKey, "tenant-a", "identity-a", 2, "rp-a")
	if err != nil {
		t.Fatal(err)
	}
	appendFact("tenant-a", succession.TypeRPAck, succession.RPAckV1{
		TenantID: "tenant-a", IdentityID: "identity-a", Epoch: 2, RelyingParty: "rp-a", AckSignature: sig})
	for i := range 40 {
		appendFact("tenant-a", succession.TypeRPAck, succession.RPAckV1{
			TenantID: "tenant-a", IdentityID: "identity-a", Epoch: 2,
			RelyingParty: fmt.Sprintf("unlisted-%d", i), AckSignature: []byte("no"),
		})
		appendFact("tenant-a", succession.TypeRPAck, succession.RPAckV1{
			TenantID: "tenant-a", IdentityID: "identity-a", Epoch: 2, RelyingParty: "rp-a", AckSignature: sig,
		})
	}
	appendFact("tenant-b", succession.TypeRPAck, succession.RPAckV1{
		TenantID: "tenant-b", IdentityID: "identity-a", Epoch: 2, RelyingParty: "rp-a", AckSignature: sig})
	appendFact("tenant-a", succession.TypeRetirement, succession.RetirementV1{
		TenantID: "tenant-a", IdentityID: "identity-retired", Epoch: 3})
	check := func() {
		t.Helper()
		view, err := collectTenantRetirementEvidence(ctx, log, "tenant-a", policies, time.Hour, time.Now().Add(time.Second))
		if err != nil {
			t.Fatal(err)
		}
		active := view[retirementEvidenceKey{"identity-a", 2}]
		retired := view[retirementEvidenceKey{"identity-retired", 3}]
		if len(view) != 2 || active == nil || len(active.acks) != 1 || active.acks[0].RelyingParty != "rp-a" ||
			active.retired || retired == nil || !retired.retired || len(retired.acks) != 0 {
			t.Fatalf("policy-bound evidence: active=%+v retired=%+v count=%d", active, retired, len(view))
		}
	}
	check()
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	log, err = eventstest.OpenFixture(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	check()
}

func TestRetirementWorkerReplaysOnlyNewTenantEvidence(t *testing.T) {
	ctx := t.Context()
	const tenant = "c5e363cf-40a7-400b-a60e-3a158b31d4f3"
	st := retirementDB.Open(t)
	source := serving.NewLocalSource(t, st, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	log, _ := source.Open(t, pcasstore.AuthorityProjectionOptions(st)...)
	if err := coreorch.NewOrchestrator(log, st, nil).RegisterTenant(ctx, tenant, "Retirement customer", "register"); err != nil {
		t.Fatal(err)
	}
	svc := succapi.NewService(st, log, nil)
	key, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	roster, err := json.Marshal([]map[string]any{{"relying_party": "rp-a", "public_der": key.Public().DER}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ConfigureRetirementPolicy(ctx, tenant, succapi.RetirementPolicyRequest{
		IdentityID: "identity-a", PredecessorEpoch: 2, Threshold: 1, Roster: roster,
	}); err != nil {
		t.Fatal(err)
	}
	policy, found, err := pcasstore.New(st).GetRetirementPolicy(ctx, tenant, "identity-a", 2)
	if err != nil || !found {
		t.Fatalf("read active retirement policy: found=%v err=%v", found, err)
	}
	sig, err := retirement.SignAck(key, tenant, "identity-a", 2, "rp-a")
	if err != nil {
		t.Fatal(err)
	}
	appendAck := func() {
		t.Helper()
		event, err := succession.Encode(succession.RPAckV1{TenantID: tenant, IdentityID: "identity-a",
			Epoch: 2, RelyingParty: "rp-a", AckSignature: sig})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := log.Append(ctx, event); err != nil {
			t.Fatal(err)
		}
	}
	read := func(previous *retirementEvidenceCheckpoint, policies []pcasstore.RetirementPolicy) *retirementEvidenceCheckpoint {
		t.Helper()
		cut, err := observeRetirementEvidenceCut(ctx, log)
		if err != nil {
			t.Fatal(err)
		}
		checkpoint, err := collectTenantRetirementEvidenceSince(ctx, log, tenant, policies,
			time.Hour, time.Now().Add(time.Second), cut, previous)
		if err != nil {
			t.Fatal(err)
		}
		return checkpoint
	}
	if _, err := svc.RecordAck(ctx, tenant, succapi.AckRequest{IdentityID: policy.IdentityID, Epoch: 2, RelyingParty: "rp-a", Signature: sig}); err != nil {
		t.Fatal(err)
	}
	first := read(nil, []pcasstore.RetirementPolicy{policy})
	if first.scanned != 1 || len(first.view[retirementEvidenceKey{"identity-a", 2}].acks) != 1 {
		t.Fatalf("first evidence cut: scanned=%d view=%+v", first.scanned, first.view)
	}
	second := read(first, []pcasstore.RetirementPolicy{policy})
	if second.scanned != 0 || len(second.view[retirementEvidenceKey{"identity-a", 2}].acks) != 1 {
		t.Fatalf("unchanged evidence cut: scanned=%d view=%+v", second.scanned, second.view)
	}
	appendAck()
	third := read(second, []pcasstore.RetirementPolicy{policy})
	if third.scanned != 1 || len(third.view[retirementEvidenceKey{"identity-a", 2}].acks) != 1 {
		t.Fatalf("advanced evidence cut: scanned=%d view=%+v", third.scanned, third.view)
	}
	policy.UpdatedAt = time.Now().UTC()
	changed := read(third, []pcasstore.RetirementPolicy{policy})
	if changed.scanned != 0 || len(changed.view[retirementEvidenceKey{"identity-a", 2}].acks) != 0 {
		t.Fatalf("updated policy retained prior acknowledgments: scanned=%d view=%+v", changed.scanned, changed.view)
	}
	appendAck()
	refreshed := read(changed, []pcasstore.RetirementPolicy{policy})
	if refreshed.scanned != 1 || len(refreshed.view[retirementEvidenceKey{"identity-a", 2}].acks) != 1 {
		t.Fatalf("refreshed policy evidence: scanned=%d view=%+v", refreshed.scanned, refreshed.view)
	}
	otherGeneration := *refreshed
	otherGeneration.cut.generation = "prior-generation"
	full := read(&otherGeneration, []pcasstore.RetirementPolicy{policy})
	if full.scanned != 3 || len(full.view[retirementEvidenceKey{"identity-a", 2}].acks) != 1 {
		t.Fatalf("new generation evidence cut: scanned=%d view=%+v", full.scanned, full.view)
	}
}
