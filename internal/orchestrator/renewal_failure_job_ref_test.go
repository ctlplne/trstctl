// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
)

type renewalJobFixture struct {
	identityID, runID string
	jobID             int64
	attempt           store.RenewalAttempt
}

// seedRenewalJob gives an identity a running rotation run and a claimed host job.
func seedRenewalJob(t *testing.T, s *store.Store, outbox *orchestrator.Outbox, tenant, identityID, runID, agentID string, filler int) renewalJobFixture {
	t.Helper()
	ctx := t.Context()
	seedLifecycleIdentity(t, s, tenant, identityID, orchestrator.StateRenewing)
	cert, err := s.UpsertCertificate(ctx, store.Certificate{TenantID: tenant, Fingerprint: "fp-" + identityID, Subject: "svc.example.test", Source: "issued"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	run := store.RotationRun{ID: runID, TenantID: tenant, IdentityID: identityID, Status: "running", Trigger: "scheduled",
		PredecessorFingerprint: cert.Fingerprint, IdempotencyKey: "run-" + runID, CreatedAt: now, UpdatedAt: now}
	payload, _ := json.Marshal(map[string]string{"identity_id": identityID, "rotation_run_id": runID, "predecessor_certificate_id": cert.ID})
	var jobID int64
	if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		if err := s.ApplyRotationRunRecordedTx(ctx, tx, run); err != nil {
			return err
		}
		// Rows of other work move the shared counter well past the tenant's own.
		for i := 0; i < filler; i++ {
			if _, err := outbox.Enqueue(ctx, tx, orchestrator.Entry{TenantID: tenant, Destination: "notification.expiry", IdempotencyKey: fmt.Sprintf("filler-%s-%d", runID, i), Payload: []byte(`{}`)}); err != nil {
				return err
			}
		}
		var err error
		jobID, err = outbox.Enqueue(ctx, tx, orchestrator.Entry{TenantID: tenant, Destination: "endpoint.renew", IdempotencyKey: "host-renew:renew:run-" + runID, Payload: payload, RequiredAgentRole: "host", RequiredAgentID: agentID})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	jobs, err := s.ClaimAgentJobs(ctx, tenant, agentID, []string{"endpoint.renew"}, []string{"host"}, 50, time.Minute, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	for _, j := range jobs {
		if j.ID == jobID {
			return renewalJobFixture{identityID: identityID, runID: runID, jobID: jobID,
				attempt: store.RenewalAttempt{JobID: jobID, Attempt: j.ClaimAttempts}}
		}
	}
	t.Fatalf("job %d not claimed", jobID)
	return renewalJobFixture{}
}

func renewalFailureEvents(t *testing.T, log *events.Log, tenant, identityID string) []events.Event {
	t.Helper()
	var out []events.Event
	if err := log.Replay(t.Context(), 0, func(e events.Event) error {
		if e.TenantID == tenant && e.Type == projections.EventIdentityRenewalFailed &&
			strings.Contains(string(e.Data), identityID) {
			out = append(out, e)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func alertOf(t *testing.T, e events.Event) notify.Alert {
	t.Helper()
	var payload struct {
		SideEffect struct {
			Payload []byte `json:"payload"`
		} `json:"side_effect"`
	}
	if err := json.Unmarshal(e.Data, &payload); err != nil {
		t.Fatal(err)
	}
	var alert notify.Alert
	if err := json.Unmarshal(payload.SideEffect.Payload, &alert); err != nil {
		t.Fatal(err)
	}
	return alert
}

// C0543, M0067: the renewal failure event and the alert it retains name the
// failed host job by the tenant's reference and number, never the outbox row. A
// failure retained by an older replica with the raw row is recovered as the same
// failure: no second event, no second alert, and the API and the delivered text
// show one number for old and new alike.
func TestC0543RenewalFailureEventCarriesJobReferenceAndRecoversRawRetainedEvent(t *testing.T) {
	s, log := newStore(t), openLog(t)
	ctx := t.Context()
	const idX = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	const idY = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaab"
	const runX = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	const runY = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbc"
	const agentID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	outbox := orchestrator.NewOutbox(s)
	orch := orchestrator.NewOrchestrator(log, s, outbox)
	x := seedRenewalJob(t, s, outbox, tenantA, idX, runX, agentID, 3)
	y := seedRenewalJob(t, s, outbox, tenantA, idY, runY, agentID, 5)

	// New writer: the event is at the reference version, the raw row is absent
	// from the event bytes and the alert text, and the text names the number the
	// API shows.
	if err := orch.FailRenewalAttempt(ctx, tenantA, idX, "attempt failed", x.attempt); err != nil {
		t.Fatal(err)
	}
	got := renewalFailureEvents(t, log, tenantA, idX)
	if len(got) != 1 || got[0].SchemaVersion != projections.LifecycleRenewalFailureRefEventSchemaVersion {
		t.Fatalf("events = %d, version %v", len(got), got)
	}
	newEvent := got[0]
	alert := alertOf(t, newEvent)
	rawRow := fmt.Sprintf("%d", x.jobID)
	if !tenantview.IsRef(alert.RenewalJobID) || alert.RenewalJobID == x.jobID ||
		strings.Contains(alert.Detail, "host job "+rawRow+",") || strings.Contains(string(newEvent.Data), `\"renewal_job_id\":`+rawRow+",") {
		t.Fatalf("alert names the raw row %d: %+v", x.jobID, alert)
	}
	shownX := tenantview.MaskID(tenantA, tenantview.OutboxID, x.jobID)
	if want := fmt.Sprintf(" Failed host job %d, attempt %d.", shownX, x.attempt.Attempt); !strings.Contains(alert.Detail, want) {
		t.Fatalf("detail %q lacks %q", alert.Detail, want)
	}
	if row, ok := projections.OutboxRowID(tenantA, alert.RenewalJobID); !ok || row != x.jobID {
		t.Fatalf("reference resolves to %d (%v), want %d", row, ok, x.jobID)
	}
	if err := projections.ValidateLifecycleApprovalEvent(newEvent); err != nil {
		t.Fatalf("new event invalid: %v", err)
	}
	// Another tenant's reference for the same row differs, and a raw row under the
	// reference version is refused.
	if projections.EventOutboxRef(tenantB, x.jobID) == alert.RenewalJobID {
		t.Fatal("two tenants share one reference for a row")
	}
	// N-1: the version is unknown to a binary from before this change.
	old := newEvent
	old.SchemaVersion = projections.LifecycleRenewalFailureRefEventSchemaVersion + 1
	if err := projections.ValidateSchemaVersion(old); err == nil {
		t.Fatal("unknown newer lifecycle version accepted")
	}

	// Older replica: build the raw-shaped event it would have retained for Y from
	// the event just written, with Y's identity, run and job.
	var versionY uint64
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		var err error
		_, versionY, err = s.IdentityApprovalTargetTx(ctx, tx, tenantA, idY, false)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	eventY := uuid.NewSHA1(uuid.NameSpaceOID, []byte(fmt.Sprintf("renewal-failure-event\x00%s\x00%s\x00%d", tenantA, idY, versionY))).String()
	rawAlert := alert
	rawAlert.OperationID = "renewal-failure:" + eventY
	rawAlert.IdentityID = idY
	rawAlert.RotationRunID = runY
	rawAlert.RenewalJobID = y.jobID
	rawAlert.Detail = strings.NewReplacer(idX, idY, runX, runY,
		fmt.Sprintf("host job %d,", shownX), fmt.Sprintf("host job %d,", y.jobID)).Replace(alert.Detail)
	rawAlertJSON, err := json.Marshal(rawAlert)
	if err != nil {
		t.Fatal(err)
	}
	var outer map[string]any
	if err := json.Unmarshal([]byte(strings.ReplaceAll(string(newEvent.Data), idX, idY)), &outer); err != nil {
		t.Fatal(err)
	}
	effect := outer["side_effect"].(map[string]any)
	effect["idempotency_key"] = eventY
	effect["payload"] = rawAlertJSON
	rawData, err := json.Marshal(outer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(ctx, events.Event{ID: eventY, Type: projections.EventIdentityRenewalFailed, TenantID: tenantA,
		SchemaVersion: projections.LifecycleSideEffectEventSchemaVersion, Data: rawData}); err != nil {
		t.Fatal(err)
	}
	if err := orch.FailRenewalAttempt(ctx, tenantA, idY, "attempt failed", y.attempt); err != nil {
		t.Fatalf("raw-shape retained event was not recovered: %v", err)
	}
	// There is one event and one alert for Y.
	if evs := renewalFailureEvents(t, log, tenantA, idY); len(evs) != 1 || evs[0].SchemaVersion != projections.LifecycleSideEffectEventSchemaVersion {
		t.Fatalf("Y events = %d (%+v), want the one retained raw-shape event", len(evs), evs)
	}
	var alerts int
	var body []byte
	if err := s.SystemPool().QueryRow(ctx, `SELECT count(*) FROM outbox WHERE tenant_id=$1 AND destination=$2 AND convert_from(payload,'UTF8') LIKE '%'||$3||'%'`,
		tenantA, notify.DestinationRenewalFailure, idY).Scan(&alerts); err != nil {
		t.Fatal(err)
	}
	if alerts != 1 {
		t.Fatalf("alerts for Y = %d, want 1", alerts)
	}
	if err := s.SystemPool().QueryRow(ctx, `SELECT payload FROM outbox WHERE tenant_id=$1 AND destination=$2 AND convert_from(payload,'UTF8') LIKE '%'||$3||'%'`,
		tenantA, notify.DestinationRenewalFailure, idY).Scan(&body); err != nil {
		t.Fatal(err)
	}
	var queued notify.Alert
	if err := json.Unmarshal(body, &queued); err != nil || queued.RenewalJobID != y.jobID {
		t.Fatalf("recovered alert is not the retained one: %+v %v", queued, err)
	}
	// Old and new alerts show one number: the API's masked job ID, in the field
	// and in the delivered text.
	for _, c := range []struct {
		name  string
		alert notify.Alert
		row   int64
	}{{"new", alert, x.jobID}, {"retained raw", queued, y.jobID}} {
		shown, detail := c.alert.RenewalJobShown(tenantA)
		want := tenantview.MaskID(tenantA, tenantview.OutboxID, c.row)
		if shown != want || !strings.Contains(detail, fmt.Sprintf("Failed host job %d, attempt", want)) ||
			strings.Contains(detail, fmt.Sprintf("host job %d,", c.row)) {
			t.Fatalf("%s alert shows %d / %q, want %d", c.name, shown, detail, want)
		}
		if delivered := c.alert.ForTenant(tenantA); delivered.RenewalJobID != want || delivered.Detail != detail {
			t.Fatalf("%s alert delivers %d / %q", c.name, delivered.RenewalJobID, delivered.Detail)
		}
	}
}
