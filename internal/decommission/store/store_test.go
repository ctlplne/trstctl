// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	embeddedpostgres "trstctl.com/trstctl/third_party/embedded-postgres"

	"trstctl.com/trstctl/internal/decommission/depstate"
	decstore "trstctl.com/trstctl/internal/decommission/store"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/projections"
	corestore "trstctl.com/trstctl/internal/store"
)

const (
	tenantA = "11111111-1111-1111-1111-111111111111"
	tenantB = "22222222-2222-2222-2222-222222222222"
)

var testDSN string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "trstctl-vdec-store-pg")
	if err != nil {
		panic(err)
	}
	port := freePort()
	pg := embeddedpostgres.NewDatabase(embeddedpostgres.DefaultConfig().Ephemeral().
		Version(embeddedpostgres.V16).
		Port(port).
		RuntimePath(dir + "/rt").
		DataPath(dir + "/data").
		BinariesPath(dir + "/bin").
		Logger(io.Discard).
		StartTimeout(60 * time.Second))
	if err := pg.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "embedded postgres start:", err)
		_ = os.RemoveAll(dir)
		os.Exit(1)
	}
	testDSN = fmt.Sprintf("postgres://postgres:postgres@localhost:%d/postgres", port)
	code := m.Run()
	_ = pg.Stop()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// freePort reserves an ephemeral TCP port and reports it as a uint32, the width
// the embedded-postgres builder takes, so no caller needs a width conversion.
func freePort() uint32 {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer func() { _ = l.Close() }()
	p := l.Addr().(*net.TCPAddr).Port
	if p <= 0 || p > math.MaxUint16 {
		panic(fmt.Sprintf("freePort: listener reported out-of-range TCP port %d", p))
	}
	return uint32(p)
}

func newRepoOn(t *testing.T, dbName string) *decstore.Repo {
	return decstore.New(newCoreStoreOn(t, dbName))
}

func newCoreStoreOn(t *testing.T, dbName string) *corestore.Store {
	t.Helper()
	ctx := context.Background()

	admin, err := pgx.Connect(ctx, testDSN)
	if err != nil {
		t.Fatalf("admin connect: %v", err)
	}
	defer func() { _ = admin.Close(ctx) }()
	_, _ = admin.Exec(ctx, "DROP DATABASE IF EXISTS "+pgx.Identifier{dbName}.Sanitize())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{dbName}.Sanitize()); err != nil {
		t.Fatalf("create db %s: %v", dbName, err)
	}
	dsn := strings.TrimSuffix(testDSN, "/postgres") + "/" + dbName

	cs, err := corestore.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("core store open: %v", err)
	}
	// Each test opens its own database; closing the pool keeps the embedded
	// server under its connection limit as the file grows.
	t.Cleanup(cs.Close)
	cs.WithExtraMigrations(decstore.MigrationsFS())
	if err := cs.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return cs
}

func TestDependencyProjectionRecoversManagedCAIssuanceAndDisposition(t *testing.T) {
	core := newCoreStoreOn(t, "vdec_ca_issuance")
	projection := decstore.NewDependencyProjection(core)
	repo := decstore.New(core)
	ctx := context.Background()
	const caID = "44444444-4444-4444-8444-444444444444"
	const leafID = "55555555-5555-4555-8555-555555555555"
	leaf, err := json.Marshal(projections.CAEndEntityInventoried{ID: leafID, CAID: caID, Serial: "72"})
	if err != nil {
		t.Fatal(err)
	}
	issued := eventspec.Event{
		ID: "issued-leaf-72", Type: projections.EventCAEndEntityIssued,
		TenantID: tenantA, SchemaVersion: projections.CAEndEntityInventorySchemaVersion,
		Sequence: 17, Data: leaf,
	}
	if err := projection.Apply(ctx, issued); err != nil {
		t.Fatal(err)
	}
	if err := projection.Apply(ctx, issued); err != nil {
		t.Fatalf("duplicate issuance changed projection: %v", err)
	}
	state, found, err := repo.FetchKeyState(ctx, tenantA, caID)
	if err != nil || !found || !reflect.DeepEqual(state.Registered, []depstate.Dependent{dep(depstate.DependentCredential, leafID)}) {
		t.Fatalf("issued leaf missing from indexed checklist: found=%t state=%+v error=%v", found, state, err)
	}
	if _, found, err := repo.FetchKeyState(ctx, tenantB, caID); err != nil || found {
		t.Fatalf("neighbor tenant saw CA dependency: found=%t error=%v", found, err)
	}
	released := mustEncode(t, depstate.DependencyReleasedV1{
		TenantID: tenantA, KeyID: caID, Dependent: dep(depstate.DependentCredential, leafID), Reason: "replacement verified",
	}, 18)
	if err := projection.Apply(ctx, released); err != nil {
		t.Fatal(err)
	}
	state, found, err = repo.FetchKeyState(ctx, tenantA, caID)
	if err != nil || !found || len(state.Unaccounted()) != 0 || len(state.Accounted) != 1 {
		t.Fatalf("release not reflected in checklist: found=%t state=%+v error=%v", found, state, err)
	}
	if err := projection.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	if _, found, err := repo.FetchKeyState(ctx, tenantA, caID); err != nil || found {
		t.Fatalf("reset retained derived evidence: found=%t error=%v", found, err)
	}
	for _, event := range []eventspec.Event{issued, released} {
		if err := projection.Apply(ctx, event); err != nil {
			t.Fatalf("cold replay %s: %v", event.Type, err)
		}
	}
	state, found, err = repo.FetchKeyState(ctx, tenantA, caID)
	if err != nil || !found || len(state.Registered) != 1 || len(state.Accounted) != 1 {
		t.Fatalf("cold replay lost dependency evidence: found=%t state=%+v error=%v", found, state, err)
	}
	if err := projection.Apply(ctx, eventspec.Event{Type: projections.EventTenantOffboarded, TenantID: tenantA, Sequence: 19}); err != nil {
		t.Fatal(err)
	}
	if _, found, err := repo.FetchKeyState(ctx, tenantA, caID); err != nil || found {
		t.Fatalf("offboard retained CA dependency: found=%t error=%v", found, err)
	}
	// A completion that arrives before its registration must not create a
	// reassuring zero-dependent checklist. Once the original issuance is
	// replayed, the prior completion must still account for that exact leaf.
	if err := projection.Apply(ctx, released); err != nil {
		t.Fatal(err)
	}
	if _, found, err := repo.FetchKeyState(ctx, tenantA, caID); err != nil || found {
		t.Fatalf("unmatched release became a safe checklist: found=%t error=%v", found, err)
	}
	if err := projection.Apply(ctx, issued); err != nil {
		t.Fatal(err)
	}
	state, found, err = repo.FetchKeyState(ctx, tenantA, caID)
	if err != nil || !found || len(state.Registered) != 1 || len(state.Accounted) != 1 {
		t.Fatalf("out-of-order replay lost exact completion: found=%t state=%+v error=%v", found, state, err)
	}
}

func TestSourceBoundReleaseCannotAccountARegistrationThatArrivesLater(t *testing.T) {
	core := newCoreStoreOn(t, "vdec_release_order")
	projection := decstore.NewDependencyProjection(core)
	repo := decstore.New(core)
	ctx := context.Background()
	const caID = "44444444-4444-4444-8444-444444444444"
	const leafID = "55555555-5555-4555-8555-555555555555"
	release := mustEncode(t, depstate.DependencyReleasedV2{
		TenantID: tenantA, KeyID: caID, Dependent: dep(depstate.DependentCredential, leafID),
		SourceEventID: "issued-leaf-72", SourceSequence: 17, Serial: "72", CertificateSHA256: strings.Repeat("a", 64),
		CeremonyID: "66666666-6666-4666-8666-666666666666", Actor: "operator",
		ApprovalEventIDs: []string{"approval-one", "approval-two"}, Reason: "reviewed external use", RiskAccepted: true,
	}, 18)
	if err := projection.Apply(ctx, release); err == nil {
		t.Fatal("source-bound release created an unregistered dependent")
	}
	leaf, err := json.Marshal(projections.CAEndEntityInventoried{ID: leafID, CAID: caID, Serial: "72"})
	if err != nil {
		t.Fatal(err)
	}
	issued := eventspec.Event{ID: "issued-leaf-72", Type: projections.EventCAEndEntityIssued,
		TenantID: tenantA, SchemaVersion: projections.CAEndEntityInventorySchemaVersion,
		Sequence: 17, Data: leaf}
	if err := projection.Apply(ctx, issued); err != nil {
		t.Fatal(err)
	}
	state, found, err := repo.FetchKeyState(ctx, tenantA, caID)
	if err != nil || !found || len(state.Unaccounted()) != 1 {
		t.Fatalf("future registration was neutralized: found=%t state=%+v error=%v", found, state, err)
	}
}

func mustEncode(t *testing.T, p depstate.Payload, seq uint64) eventspec.Event {
	t.Helper()
	e, err := depstate.Encode(p)
	if err != nil {
		t.Fatalf("Encode(%T): %v", p, err)
	}
	e.Sequence = seq
	return e
}

func dep(class depstate.DependentClass, id string) depstate.Dependent {
	return depstate.Dependent{Class: class, ID: id}
}

func replayEvents(t *testing.T, tenantID string) []eventspec.Event {
	t.Helper()
	return []eventspec.Event{
		mustEncode(t, depstate.DependencyRegisteredV1{TenantID: tenantID, KeyID: "key-a", Dependent: dep(depstate.DependentCiphertext, "ct-1")}, 10),
		mustEncode(t, depstate.DependencyRegisteredV1{TenantID: tenantID, KeyID: "key-a", Dependent: dep(depstate.DependentCredential, "cred-1")}, 11),
		mustEncode(t, depstate.DependencyRegisteredV1{TenantID: tenantID, KeyID: "key-a", Dependent: dep(depstate.DependentWrappedKey, "wrap-1")}, 12),
		mustEncode(t, depstate.DependencyRegisteredV1{TenantID: tenantID, KeyID: "key-a", Dependent: dep(depstate.DependentLeasedSecret, "lease-1")}, 13),
		mustEncode(t, depstate.ReprotectionCompletedV1{TenantID: tenantID, KeyID: "key-a", JobID: "job-ct-1", Dependent: dep(depstate.DependentCiphertext, "ct-1"), SuccessorKeyID: "key-b"}, 14),
		mustEncode(t, depstate.DependencyReleasedV1{TenantID: tenantID, KeyID: "key-a", Dependent: dep(depstate.DependentCredential, "cred-1"), Reason: "expired"}, 15),
		mustEncode(t, depstate.RevocationCompletedV1{TenantID: tenantID, KeyID: "key-a", JobID: "job-lease-1", Dependent: dep(depstate.DependentLeasedSecret, "lease-1"), Destination: "vault/prod"}, 16),
		mustEncode(t, depstate.DependencyErasureDesignatedV1{TenantID: tenantID, KeyID: "key-a", Dependent: dep(depstate.DependentDataSet, "dataset-1"), DesignationRef: "erase/customer-1"}, 17),
	}
}

func TestDepState_DeterministicReplayProjection(t *testing.T) {
	repo := newRepoOn(t, "vdec_det_replay")
	ctx := context.Background()
	events := replayEvents(t, tenantA)

	if err := repo.RebuildTenant(ctx, tenantA, events); err != nil {
		t.Fatalf("rebuild tenant: %v", err)
	}
	expectedProjection, err := depstate.Fold(events)
	if err != nil {
		t.Fatalf("depstate fold: %v", err)
	}
	expected, ok := expectedProjection.Lookup(tenantA, "key-a")
	if !ok {
		t.Fatal("expected projection missing tenant/key")
	}
	got, found, err := repo.FetchKeyState(ctx, tenantA, "key-a")
	if err != nil || !found {
		t.Fatalf("fetch key state: found=%v err=%v", found, err)
	}
	if !reflect.DeepEqual(got, expected) {
		t.Fatalf("store projection mismatch:\n got  %#v\n want %#v", got, expected)
	}

	if err := repo.RebuildTenant(ctx, tenantA, events); err != nil {
		t.Fatalf("second rebuild tenant: %v", err)
	}
	gotAgain, found, err := repo.FetchKeyState(ctx, tenantA, "key-a")
	if err != nil || !found {
		t.Fatalf("fetch after second rebuild: found=%v err=%v", found, err)
	}
	if !reflect.DeepEqual(gotAgain, expected) {
		t.Fatalf("second rebuild changed projection:\n got  %#v\n want %#v", gotAgain, expected)
	}
}

func TestRLS_DecommissionStoreCrossTenantDenied(t *testing.T) {
	repo := newRepoOn(t, "vdec_rls")
	ctx := context.Background()
	if err := repo.RebuildTenant(ctx, tenantA, replayEvents(t, tenantA)); err != nil {
		t.Fatalf("rebuild tenantA: %v", err)
	}

	if _, found, err := repo.FetchKeyState(ctx, tenantB, "key-a"); err != nil || found {
		t.Fatalf("tenantB saw tenantA key state: found=%v err=%v", found, err)
	}
	if completions, err := repo.ListCompletionEvents(ctx, tenantB, "key-a"); err != nil || len(completions) != 0 {
		t.Fatalf("tenantB completion events = %d err=%v, want 0 nil", len(completions), err)
	}

	if err := repo.RebuildTenant(ctx, tenantB, replayEvents(t, tenantB)); err != nil {
		t.Fatalf("rebuild tenantB: %v", err)
	}
	gotA, found, err := repo.FetchKeyState(ctx, tenantA, "key-a")
	if err != nil || !found {
		t.Fatalf("tenantA fetch after tenantB write: found=%v err=%v", found, err)
	}
	gotB, found, err := repo.FetchKeyState(ctx, tenantB, "key-a")
	if err != nil || !found {
		t.Fatalf("tenantB own fetch: found=%v err=%v", found, err)
	}
	if gotA.TenantID == gotB.TenantID {
		t.Fatalf("tenant isolation lost: tenantA=%q tenantB=%q", gotA.TenantID, gotB.TenantID)
	}
}

func TestCompletionAndRevocationIndexesSupportGateSets(t *testing.T) {
	repo := newRepoOn(t, "vdec_gate_sets")
	ctx := context.Background()
	if err := repo.RebuildTenant(ctx, tenantA, replayEvents(t, tenantA)); err != nil {
		t.Fatalf("rebuild tenantA: %v", err)
	}

	unaccounted, err := repo.UnaccountedDependents(ctx, tenantA, "key-a")
	if err != nil {
		t.Fatalf("unaccounted dependents: %v", err)
	}
	wantUnaccounted := []depstate.Dependent{dep(depstate.DependentWrappedKey, "wrap-1")}
	if !reflect.DeepEqual(unaccounted, wantUnaccounted) {
		t.Fatalf("unaccounted = %#v, want %#v", unaccounted, wantUnaccounted)
	}

	completions, err := repo.ListCompletionEvents(ctx, tenantA, "key-a")
	if err != nil {
		t.Fatalf("completion events: %v", err)
	}
	if len(completions) != 2 {
		t.Fatalf("completion event count = %d, want 2", len(completions))
	}
	if completions[0].Kind != decstore.CompletionKindReprotection || completions[0].SuccessorKeyID != "key-b" {
		t.Fatalf("first completion = %+v, want reprotection under key-b", completions[0])
	}
	if completions[1].Kind != decstore.CompletionKindRevocation || completions[1].Destination != "vault/prod" {
		t.Fatalf("second completion = %+v, want vault/prod revocation", completions[1])
	}

	revocations, err := repo.ListRevocationCompletions(ctx, tenantA, "key-a")
	if err != nil {
		t.Fatalf("revocation completions: %v", err)
	}
	if len(revocations) != 1 {
		t.Fatalf("revocation completion count = %d, want 1", len(revocations))
	}
	if revocations[0].Destination != "vault/prod" || revocations[0].JobID != "job-lease-1" {
		t.Fatalf("revocation completion = %+v, want vault/prod job-lease-1", revocations[0])
	}
}

func TestCompletionEventsDoNotCollapseSharedJobID(t *testing.T) {
	repo := newRepoOn(t, "vdec_completion_shared_job")
	ctx := context.Background()
	events := []eventspec.Event{
		mustEncode(t, depstate.DependencyRegisteredV1{TenantID: tenantA, KeyID: "key-shared-job", Dependent: dep(depstate.DependentCiphertext, "ct-1")}, 1),
		mustEncode(t, depstate.DependencyRegisteredV1{TenantID: tenantA, KeyID: "key-shared-job", Dependent: dep(depstate.DependentCiphertext, "ct-2")}, 2),
		mustEncode(t, depstate.ReprotectionCompletedV1{TenantID: tenantA, KeyID: "key-shared-job", JobID: "bulk-reprotect", Dependent: dep(depstate.DependentCiphertext, "ct-1"), SuccessorKeyID: "key-b"}, 3),
		mustEncode(t, depstate.ReprotectionCompletedV1{TenantID: tenantA, KeyID: "key-shared-job", JobID: "bulk-reprotect", Dependent: dep(depstate.DependentCiphertext, "ct-2"), SuccessorKeyID: "key-b"}, 4),
	}
	if err := repo.RebuildTenant(ctx, tenantA, events); err != nil {
		t.Fatalf("rebuild tenantA: %v", err)
	}

	completions, err := repo.ListCompletionEvents(ctx, tenantA, "key-shared-job")
	if err != nil {
		t.Fatalf("completion events: %v", err)
	}
	if len(completions) != 2 {
		t.Fatalf("completion event count = %d, want 2 distinct dependents sharing one job id", len(completions))
	}
	gotDependents := []depstate.Dependent{completions[0].Dependent, completions[1].Dependent}
	wantDependents := []depstate.Dependent{dep(depstate.DependentCiphertext, "ct-1"), dep(depstate.DependentCiphertext, "ct-2")}
	if !reflect.DeepEqual(gotDependents, wantDependents) {
		t.Fatalf("completion dependents = %#v, want %#v", gotDependents, wantDependents)
	}
}

func TestCompletionProjectionRejectsConflictingSuccessor(t *testing.T) {
	repo := newRepoOn(t, "vdec_completion_conflict")
	ctx := context.Background()
	dependent := dep(depstate.DependentCredential, "leaf-a")
	events := []eventspec.Event{
		mustEncode(t, depstate.DependencyRegisteredV1{TenantID: tenantA, KeyID: "key-a", Dependent: dependent}, 1),
		mustEncode(t, depstate.ReprotectionCompletedV1{TenantID: tenantA, KeyID: "key-a", JobID: "job-a", Dependent: dependent, SuccessorKeyID: "key-b"}, 2),
		mustEncode(t, depstate.ReprotectionCompletedV1{TenantID: tenantA, KeyID: "key-a", JobID: "job-a", Dependent: dependent, SuccessorKeyID: "key-b"}, 3),
	}
	if err := repo.RebuildTenant(ctx, tenantA, events); err != nil {
		t.Fatalf("exact duplicate replay: %v", err)
	}
	completions, err := repo.ListCompletionEvents(ctx, tenantA, "key-a")
	if err != nil || len(completions) != 1 || completions[0].SuccessorKeyID != "key-b" {
		t.Fatalf("exact duplicate replay completions = %+v, err = %v", completions, err)
	}
	events = append(events, mustEncode(t, depstate.ReprotectionCompletedV1{
		TenantID: tenantA, KeyID: "key-a", JobID: "job-a", Dependent: dependent, SuccessorKeyID: "key-c",
	}, 4))
	if err := repo.RebuildTenant(ctx, tenantA, events); err == nil {
		t.Fatal("conflicting successor for one completion identity was silently accepted")
	}
	completions, err = repo.ListCompletionEvents(ctx, tenantA, "key-a")
	if err != nil {
		t.Fatal(err)
	}
	if len(completions) != 1 || completions[0].SuccessorKeyID != "key-b" {
		t.Fatalf("failed projection changed prior completion rows: %+v", completions)
	}
}

func TestCoreOnly_AppliesZeroVDECMigrations(t *testing.T) {
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, testDSN)
	if err != nil {
		t.Fatalf("admin connect: %v", err)
	}
	defer func() { _ = admin.Close(ctx) }()
	_, _ = admin.Exec(ctx, "DROP DATABASE IF EXISTS vdec_coreonly")
	if _, err := admin.Exec(ctx, "CREATE DATABASE vdec_coreonly"); err != nil {
		t.Fatalf("create db: %v", err)
	}
	dsn := strings.TrimSuffix(testDSN, "/postgres") + "/vdec_coreonly"

	core, err := corestore.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("core open: %v", err)
	}
	if err := core.Migrate(ctx); err != nil {
		t.Fatalf("core migrate: %v", err)
	}
	if reg := regclass(t, core, "decommission_key_states"); reg != nil {
		t.Fatalf("core-only migrate created a VDEC table: %q", *reg)
	}
	if reg := regclass(t, core, "decommission_retirements"); reg != nil {
		t.Fatalf("core-only migrate created the licensed retirement table: %q", *reg)
	}

	seamed, err := corestore.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("seam open: %v", err)
	}
	seamed.WithExtraMigrations(decstore.MigrationsFS())
	if err := seamed.Migrate(ctx); err != nil {
		t.Fatalf("seam migrate: %v", err)
	}
	if reg := regclass(t, seamed, "decommission_key_states"); reg == nil {
		t.Fatal("seam did not create the VDEC table")
	}
	if reg := regclass(t, seamed, "decommission_retirements"); reg == nil {
		t.Fatal("seam did not create the VDEC retirement projection table")
	}
}

func regclass(t *testing.T, s *corestore.Store, table string) *string {
	t.Helper()
	var reg *string
	if err := s.SystemPool().QueryRow(context.Background(),
		"SELECT to_regclass('public.'||$1)::text", table).Scan(&reg); err != nil {
		t.Fatalf("to_regclass(%s): %v", table, err)
	}
	return reg
}

type stubEventLookup map[string]eventspec.Event

func (s stubEventLookup) EventByID(_ context.Context, id string) (events.Event, bool, error) {
	e, ok := s[id]
	return e, ok, nil
}

// C0543: a version 4 release names its mint by event ID. The projection finds
// the mint's stream position from the retained event, so it refuses a release
// it cannot resolve, one whose mint is another tenant's, and one that precedes
// its mint, and the ledger position is never read from the payload.
func TestReferenceReleaseIsResolvedFromTheRetainedMintAndRefusedOtherwise(t *testing.T) {
	core := newCoreStoreOn(t, "vdec_reference_release")
	repo := decstore.New(core)
	ctx := context.Background()
	const caID = "44444444-4444-4444-8444-444444444444"
	const leafID = "55555555-5555-4555-8555-555555555555"
	release := mustEncode(t, depstate.DependencyReleasedV4{
		TenantID: tenantA, KeyID: caID, Dependent: dep(depstate.DependentCredential, leafID),
		SourceEventID: "issued-leaf-72", Serial: "72", CertificateSHA256: strings.Repeat("a", 64),
		CeremonyID: "66666666-6666-4666-8666-666666666666", Actor: "operator",
		ApprovalEventIDs: []string{"approval-one", "approval-two"},
		Reason:           depstate.ReleaseReasonExpiredRequesterCustody, RiskAccepted: true,
	}, 18)
	if strings.Contains(string(release.Data), "sequence") {
		t.Fatalf("the event names a position: %s", release.Data)
	}
	leaf, err := json.Marshal(projections.CAEndEntityInventoried{ID: leafID, CAID: caID, Serial: "72"})
	if err != nil {
		t.Fatal(err)
	}
	issued := eventspec.Event{ID: "issued-leaf-72", Type: projections.EventCAEndEntityIssued,
		TenantID: tenantA, SchemaVersion: projections.CAEndEntityInventorySchemaVersion, Sequence: 17, Data: leaf}

	// No lookup at all: nothing can be resolved, so nothing is released.
	if err := decstore.NewDependencyProjection(core).Apply(ctx, release); err == nil {
		t.Fatal("a reference release was projected without a way to find its mint")
	}
	// A lookup that does not hold the mint, or holds another tenant's.
	for name, lookup := range map[string]decstore.EventLookup{
		"absent": stubEventLookup{},
		"foreign tenant": stubEventLookup{"issued-leaf-72": func() eventspec.Event {
			e := issued
			e.TenantID = tenantB
			return e
		}()},
		"mint after the release": stubEventLookup{"issued-leaf-72": func() eventspec.Event {
			e := issued
			e.Sequence = 19
			return e
		}()},
	} {
		projection := decstore.NewDependencyProjection(core).WithEventLookup(lookup)
		if err := projection.Apply(ctx, issued); err != nil {
			t.Fatal(err)
		}
		if err := projection.Apply(ctx, release); err == nil {
			t.Fatalf("%s: a reference release was projected", name)
		}
	}
	state, found, err := repo.FetchKeyState(ctx, tenantA, caID)
	if err != nil || !found || len(state.Unaccounted()) != 1 {
		t.Fatalf("a refused reference release changed the checklist: found=%t state=%+v err=%v", found, state, err)
	}
	// A ledger position in a version 4 payload is the wrong shape for its version.
	withPosition := release
	withPosition.Data = []byte(strings.Replace(string(release.Data), `"serial"`, `"source_sequence":17,"serial"`, 1))
	if _, err := depstate.Decode(withPosition); err == nil {
		t.Fatal("a version 4 release carrying a position decoded")
	}
}
