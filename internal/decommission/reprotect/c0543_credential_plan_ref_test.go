// SPDX-License-Identifier: BUSL-1.1

package reprotect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/decommission/depstate"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/eventstest"
	corestore "trstctl.com/trstctl/internal/store"
	embeddedpostgres "trstctl.com/trstctl/third_party/embedded-postgres"
)

const (
	c0543TenantA = "11111111-1111-4111-8111-111111111111"
	c0543TenantB = "22222222-2222-4222-8222-222222222222"
)

func c0543Plan(tenant string, pos uint64) CredentialPlan {
	return CredentialPlan{
		Job: Job{ID: "job-a", TenantID: tenant, KeyID: "ca-a", LedgerPosition: pos, Kind: JobKindReIssue,
			Dependent:      depstate.Dependent{Class: depstate.DependentCredential, ID: "leaf-a"},
			IdempotencyKey: "idem-a"},
		IdentityID: "identity-a", SuccessorAuthorityID: "ca-b", PredecessorFingerprint: "fp",
		PredecessorSPKISHA256: "spki", TargetID: "target-a", TargetRevisionID: "rev-a", RequiredAgentID: "host-a",
		Connector: "apache", VerifyAddress: "127.0.0.1:1", VerifyServerName: "x.invalid", TTLSeconds: 60,
	}
}

func c0543Event(t *testing.T, tenant string, version int, plan CredentialPlan, position uint64) events.Event {
	t.Helper()
	plan.Job.LedgerPosition = position
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	return events.Event{Type: TypeCredentialPlan, TenantID: tenant, SchemaVersion: version, Data: raw}
}

func TestC0543CredentialPlanPositionIsReferenceAtV2(t *testing.T) {
	const pos = 987654
	ref, ok := planPositionRef(c0543TenantA, pos)
	if !ok || ref == pos || ref < 1<<52 {
		t.Fatalf("reference = %d ok=%t", ref, ok)
	}
	ev := c0543Event(t, c0543TenantA, CredentialPlanRefSchemaVersion, c0543Plan(c0543TenantA, 0), ref)
	if strings.Contains(string(ev.Data), fmt.Sprintf(`"ledger_position":%d`, pos)) {
		t.Fatalf("raw position in event bytes: %s", ev.Data)
	}
	got, err := decodeCredentialPlanEvent(ev)
	if err != nil || got.Job.LedgerPosition != pos {
		t.Fatalf("decode = %d, %v", got.Job.LedgerPosition, err)
	}
	// Two tenants: the same position yields unrelated values, and one tenant's
	// reference does not resolve for the other.
	other, _ := planPositionRef(c0543TenantB, pos)
	if other == ref {
		t.Fatal("two tenants share a reference for one position")
	}
	cross := c0543Event(t, c0543TenantB, CredentialPlanRefSchemaVersion, c0543Plan(c0543TenantB, 0), ref)
	// The permutation has no integrity check: another tenant's reference
	// resolves to some other position (or is refused), never to this one.
	if got, err := decodeCredentialPlanEvent(cross); err == nil && got.Job.LedgerPosition == pos {
		t.Fatal("another tenant's reference resolved to the same position")
	}
	// Strict shape rule in both directions.
	if _, err := decodeCredentialPlanEvent(c0543Event(t, c0543TenantA, CredentialPlanRefSchemaVersion, c0543Plan(c0543TenantA, 0), pos)); err == nil {
		t.Fatal("raw position accepted at version 2")
	}
	if _, err := decodeCredentialPlanEvent(c0543Event(t, c0543TenantA, depstate.SchemaV1, c0543Plan(c0543TenantA, 0), ref)); err == nil {
		t.Fatal("reference accepted at version 1")
	}
	// Retained version 1 still resolves with its raw number.
	v1, err := decodeCredentialPlanEvent(c0543Event(t, c0543TenantA, depstate.SchemaV1, c0543Plan(c0543TenantA, 0), pos))
	if err != nil || v1.Job.LedgerPosition != pos {
		t.Fatalf("retained v1 = %d, %v", v1.Job.LedgerPosition, err)
	}
	// N-1: a newer version is refused with the typed error.
	_, err = decodeCredentialPlanEvent(c0543Event(t, c0543TenantA, CredentialPlanRefSchemaVersion+1, c0543Plan(c0543TenantA, 0), ref))
	if !errors.Is(err, eventspec.ErrUnknownSchemaVersion) {
		t.Fatalf("newer version = %v, want ErrUnknownSchemaVersion", err)
	}
	if _, ok := planPositionRef(c0543TenantA, math.MaxInt64); ok {
		t.Fatal("unreferenceable position accepted")
	}
}

func TestC0543CredentialPlanRecordWritesReferenceAndAbsorbsRetainedV1(t *testing.T) {
	ctx := context.Background()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	if port <= 0 || port > math.MaxUint16 {
		t.Fatalf("invalid port %d", port)
	}
	pgPort := uint32(port) // #nosec G115 -- port was checked against the uint16 maximum above (CWE-190)
	pgDir := filepath.Join(t.TempDir(), "postgres")
	pg := embeddedpostgres.NewDatabase(embeddedpostgres.DefaultConfig().Ephemeral().
		Version(embeddedpostgres.V16).Port(pgPort).
		RuntimePath(filepath.Join(pgDir, "rt")).DataPath(filepath.Join(pgDir, "data")).
		BinariesPath(filepath.Join(pgDir, "bin")).Logger(io.Discard).StartTimeout(60 * time.Second))
	if err := pg.Start(); err != nil {
		t.Fatalf("start PostgreSQL: %v", err)
	}
	t.Cleanup(func() { _ = pg.Stop() })
	st, err := corestore.Open(ctx, fmt.Sprintf("postgres://postgres:postgres@127.0.0.1:%d/postgres", port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: filepath.Join(t.TempDir(), "nats")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	ledger := NewCredentialPlanLedger(log, st)

	// A new plan is written at version 2 with no raw position in its bytes.
	const pos = 424242
	plan := c0543Plan(c0543TenantA, pos)
	if recorded, err := ledger.Record(ctx, plan); err != nil || !recorded {
		t.Fatalf("record = %t, %v", recorded, err)
	}
	ev, found, err := log.EventByID(ctx, planEventID(c0543TenantA, plan.Job.ID))
	if err != nil || !found || ev.SchemaVersion != CredentialPlanRefSchemaVersion ||
		strings.Contains(string(ev.Data), fmt.Sprintf(`"ledger_position":%d`, pos)) {
		t.Fatalf("stored event version=%d found=%t err=%v data=%s", ev.SchemaVersion, found, err, ev.Data)
	}
	got, found, err := ledger.Load(ctx, c0543TenantA, plan.Job.ID)
	if err != nil || !found || got != plan {
		t.Fatalf("load = %+v found=%t err=%v", got, found, err)
	}
	// Retry: same plan, no duplicate.
	if recorded, err := ledger.Record(ctx, plan); err != nil || recorded {
		t.Fatalf("replay recorded=%t err=%v", recorded, err)
	}
	// A different position is a conflict, as it was with raw bytes.
	moved := plan
	moved.Job.LedgerPosition = pos + 1
	if _, err := ledger.Record(ctx, moved); !errors.Is(err, ErrCompletionConflict) {
		t.Fatalf("moved watermark = %v, want conflict", err)
	}

	// A retained version 1 plan (written by an older replica) is the same plan:
	// recorded again is not a new event and not a conflict.
	old := c0543Plan(c0543TenantB, 515151)
	old.Job.ID = "job-old"
	v1 := c0543Event(t, c0543TenantB, depstate.SchemaV1, old, old.Job.LedgerPosition)
	v1.ID = planEventID(c0543TenantB, old.Job.ID)
	if _, err := log.Append(ctx, v1); err != nil {
		t.Fatal(err)
	}
	if recorded, err := ledger.Record(ctx, old); err != nil || recorded {
		t.Fatalf("retained v1 recorded=%t err=%v", recorded, err)
	}
	loaded, found, err := ledger.Load(ctx, c0543TenantB, old.Job.ID)
	if err != nil || !found || loaded != old {
		t.Fatalf("retained v1 load = %+v found=%t err=%v", loaded, found, err)
	}
	// A newer-version retained event is refused on load.
	future := c0543Plan(c0543TenantA, 0)
	future.Job.ID = "job-future"
	fv := c0543Event(t, c0543TenantA, CredentialPlanRefSchemaVersion+1, future, 0)
	fv.ID = planEventID(c0543TenantA, future.Job.ID)
	if _, err := log.Append(ctx, fv); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ledger.Load(ctx, c0543TenantA, future.Job.ID); !errors.Is(err, eventspec.ErrUnknownSchemaVersion) {
		t.Fatalf("future version load = %v", err)
	}
}
