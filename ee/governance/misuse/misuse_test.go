// SPDX-License-Identifier: LicenseRef-trstctl-EE

package misuse_test

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
	"trstctl.com/trstctl/internal/eventstest"

	_ "trstctl.com/trstctl/ee" // registers the licensed event privacy catalog
	"trstctl.com/trstctl/ee/governance/misuse"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

const misuseTenant = "22222222-2222-2222-2222-222222222222"

type usageFixture struct {
	t    *testing.T
	ctx  context.Context
	st   *store.Store
	log  *events.Log
	proj *projections.Projector
	// replica is the control-plane process the next uses are counted by.
	replica string
}

// use records one credential.used note exactly as the API's recorder emits
// it, and projects it.
func (f *usageFixture) use(token, source, action string, window time.Time, count int) {
	f.t.Helper()
	payload, err := json.Marshal(projections.CredentialUsed{
		Kind: store.CredentialUsageAPIToken, CredentialID: token, Principal: "svc-" + token,
		SourceKind: store.CredentialUsageSourceNetwork, Source: source, Action: action,
		WindowStart: window.Truncate(time.Hour), UsedAt: window, Count: count, Replica: f.replica,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	ev, err := f.log.Append(f.ctx, events.Event{Type: projections.EventCredentialUsed, TenantID: misuseTenant, Data: payload})
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.proj.Apply(f.ctx, ev); err != nil {
		f.t.Fatal(err)
	}
}

func (f *usageFixture) findings() []string {
	f.t.Helper()
	var out []string
	rows, err := f.st.SystemPool().Query(f.ctx, `SELECT rule || '|' || credential_id || '|' || source || '|' || observed_count || '|' || baseline || '|' || alerted
		FROM misuse_findings WHERE tenant_id = $1 ORDER BY 1`, misuseTenant)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var row string
		if err := rows.Scan(&row); err != nil {
			f.t.Fatal(err)
		}
		out = append(out, row)
	}
	return out
}

func (f *usageFixture) alerts() []string {
	f.t.Helper()
	var out []string
	rows, err := f.st.SystemPool().Query(f.ctx, `SELECT convert_from(payload, 'UTF8') FROM outbox WHERE tenant_id = $1 AND destination = $2 ORDER BY id`,
		misuseTenant, notify.DestinationRisk)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var row string
		if err := rows.Scan(&row); err != nil {
			f.t.Fatal(err)
		}
		out = append(out, row)
	}
	return out
}

// M2: a lease requested from a new client network raises one alert with
// evidence, and so does a burst of secret reads; repeats fold into the
// finding, an alert storm is capped, and the findings rebuild from the log.
func TestMisuseDetectionAlertsOnceWithEvidenceM2(t *testing.T) {
	ctx := context.Background()
	st := newMisuseTestStore(t)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	f := &usageFixture{t: t, ctx: ctx, st: st, log: log, proj: projections.New(st)}
	reg, err := log.Append(ctx, events.Event{Type: projections.EventTenantRegistered, TenantID: misuseTenant, Data: []byte(`{"name":"misuse tenant"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.proj.Apply(ctx, reg); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	hour := now.Truncate(time.Hour)
	day := func(n int) time.Time { return hour.AddDate(0, 0, -n) }

	// The deployer token has used one network on three days.
	for n := 5; n >= 3; n-- {
		f.use("deployer", "127.0.0.0/24", projections.CredentialActionAPICall, day(n), 1)
	}
	// The reader token reads two secrets an hour on earlier days.
	for n := 6; n >= 2; n-- {
		f.use("reader", "127.0.0.0/24", projections.CredentialActionSecretRead, day(n), 2)
	}
	detector, findingsProj := misuse.NewDetector(misuse.Options{Store: st, Log: log, Now: func() time.Time { return now }})
	if err := detector.DetectOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.findings(); len(got) != 0 {
		t.Fatalf("normal use raised findings: %v", got)
	}

	// A lease request from a new network, and a burst of reads this hour.
	f.use("deployer", "10.20.30.0/24", projections.CredentialActionLeaseRequest, hour, 1)
	for count := 1; count <= 64; count *= 2 {
		f.use("reader", "127.0.0.0/24", projections.CredentialActionSecretRead, hour, count)
	}
	if err := detector.DetectOnce(ctx); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"new_source_lease|deployer|10.20.30.0/24|1|0|true",
		"secret_read_burst|reader|127.0.0.0/24|64|2|true",
	}
	if got := f.findings(); !reflect.DeepEqual(got, want) {
		t.Fatalf("findings = %v, want %v", got, want)
	}
	alerts := f.alerts()
	if len(alerts) != 2 {
		t.Fatalf("alerts = %v", alerts)
	}
	joined := strings.Join(alerts, "\n")
	for _, evidence := range []string{"10.20.30.0/24", "127.0.0.0/24", "read secrets 64 times", "largest earlier hour in 14 days was 2", "svc-deployer", `"severity":"high"`} {
		if !strings.Contains(joined, evidence) {
			t.Fatalf("alerts lack %q: %s", evidence, joined)
		}
	}

	// The same deviations again, and another new network the same day: they
	// fold into the findings, with no second alert.
	f.use("deployer", "10.20.31.0/24", projections.CredentialActionLeaseRequest, hour, 1)
	f.use("reader", "127.0.0.0/24", projections.CredentialActionSecretRead, hour, 128)
	if err := detector.DetectOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.findings(); !reflect.DeepEqual(got, want) || len(f.alerts()) != 2 {
		t.Fatalf("a repeat raised more: findings %v, %d alerts", got, len(f.alerts()))
	}

	// A storm: 40 tokens burst in the same hour. Every finding is recorded;
	// alerts stop at the tenant's hourly budget (20, two already raised).
	for i := 0; i < 40; i++ {
		f.use(fmt.Sprintf("storm-%02d", i), "127.0.0.0/24", projections.CredentialActionSecretRead, hour, 64)
	}
	if err := detector.DetectOnce(ctx); err != nil {
		t.Fatal(err)
	}
	all := f.findings()
	alerted := 0
	for _, row := range all {
		if strings.HasSuffix(row, "|true") {
			alerted++
		}
	}
	if len(all) != 42 || alerted != 20 || len(f.alerts()) != 20 {
		t.Fatalf("storm: %d findings, %d alerted, %d alert rows; want 42, 20, 20", len(all), alerted, len(f.alerts()))
	}

	// The findings read model rebuilds from the event log, and a rebuild
	// never alerts again.
	before := f.findings()
	if err := findingsProj.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.findings(); len(got) != 0 {
		t.Fatalf("reset left %d findings", len(got))
	}
	if err := log.Replay(ctx, 1, func(ev events.Event) error { return findingsProj.Apply(ctx, ev) }); err != nil {
		t.Fatal(err)
	}
	if after := f.findings(); !reflect.DeepEqual(before, after) || len(f.alerts()) != 20 {
		t.Fatalf("rebuild changed the findings or alerted again:\nbefore %v\nafter  %v (%d alerts)", before, after, len(f.alerts()))
	}
	t.Logf("M2_OK findings=%d alerted=%d", len(before), alerted)
}

// TestC0079SecretReadBurstSumsEveryNetwork proves a token's reads spread across
// client networks, each below the floor, still count together as one hour.
func TestC0079SecretReadBurstSumsEveryNetwork(t *testing.T) {
	ctx := context.Background()
	st := newMisuseTestStore(t)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	f := &usageFixture{t: t, ctx: ctx, st: st, log: log, proj: projections.New(st)}
	reg, err := log.Append(ctx, events.Event{Type: projections.EventTenantRegistered, TenantID: misuseTenant, Data: []byte(`{"name":"misuse tenant"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.proj.Apply(ctx, reg); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	hour := now.Truncate(time.Hour)
	f.use("spread", "10.0.1.0/24", projections.CredentialActionSecretRead, hour.AddDate(0, 0, -3), 2)
	// 32 reads from each of three networks: none reaches the floor of 64, the
	// token's hour is 96.
	for _, source := range []string{"10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"} {
		for count := 1; count <= 32; count *= 2 {
			f.use("spread", source, projections.CredentialActionSecretRead, hour, count)
		}
	}
	detector, _ := misuse.NewDetector(misuse.Options{Store: st, Log: log, Now: func() time.Time { return now }})
	if err := detector.DetectOnce(ctx); err != nil {
		t.Fatal(err)
	}
	got := f.findings()
	if len(got) != 1 || !strings.HasPrefix(got[0], "secret_read_burst|spread|") || !strings.Contains(got[0], "|96|2|") {
		t.Fatalf("findings = %v, want one secret_read_burst of 96 against a baseline of 2", got)
	}
}

// C0079: each replica counts the requests it served, so an hour's count is the
// sum over replicas; and a token that reads secrets from a network it has not
// used, while it has a normal one, raises new_source_secret_read however few
// the reads.
func TestC0079ReplicasAddUpAndANewNetworkSecretReadIsFound(t *testing.T) {
	ctx := context.Background()
	st := newMisuseTestStore(t)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	f := &usageFixture{t: t, ctx: ctx, st: st, log: log, proj: projections.New(st)}
	reg, err := log.Append(ctx, events.Event{Type: projections.EventTenantRegistered, TenantID: misuseTenant, Data: []byte(`{"name":"misuse tenant"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.proj.Apply(ctx, reg); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	hour := now.Truncate(time.Hour)
	// Three replicas each served 32 reads of one token from one network: no
	// replica reaches the floor of 64, the hour is 96.
	for _, replica := range []string{"replica-a", "replica-b", "replica-c"} {
		f.replica = replica
		for count := 1; count <= 32; count *= 2 {
			f.use("balanced", "10.9.1.0/24", projections.CredentialActionSecretRead, hour, count)
		}
	}
	// A token with a normal network (three days) reads twice from another.
	f.replica = "replica-a"
	for day := 3; day >= 1; day-- {
		f.use("moved", "10.9.2.0/24", projections.CredentialActionSecretRead, hour.AddDate(0, 0, -day), 1)
	}
	f.use("moved", "198.51.100.0/24", projections.CredentialActionSecretRead, hour, 2)
	detector, _ := misuse.NewDetector(misuse.Options{Store: st, Log: log, Now: func() time.Time { return now }})
	if err := detector.DetectOnce(ctx); err != nil {
		t.Fatal(err)
	}
	got := f.findings()
	if len(got) != 2 || !strings.HasPrefix(got[0], "new_source_secret_read|moved|198.51.100.0/24|2|") ||
		!strings.HasPrefix(got[1], "secret_read_burst|balanced|10.9.1.0/24|96|") {
		t.Fatalf("findings = %v, want a new-network secret read and a burst of 96 summed over replicas", got)
	}
	if alerts := f.alerts(); len(alerts) != 2 || !strings.Contains(strings.Join(alerts, "\n"), "a network it has not used on 3 different days") {
		t.Fatalf("alerts = %v", alerts)
	}
}

// TestC0113DetectorSeesUsageGaps proves the detector notes a tenant whose
// usage recorder dropped uses inside the detection window.
func TestC0113DetectorSeesUsageGaps(t *testing.T) {
	ctx := context.Background()
	st := newMisuseTestStore(t)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	f := &usageFixture{t: t, ctx: ctx, st: st, log: log, proj: projections.New(st)}
	reg, err := log.Append(ctx, events.Event{Type: projections.EventTenantRegistered, TenantID: misuseTenant, Data: []byte(`{"name":"misuse tenant"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.proj.Apply(ctx, reg); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	f.use("gap-token", "10.0.1.0/24", projections.CredentialActionSecretRead, now.Truncate(time.Hour), 1)
	detector, _ := misuse.NewDetector(misuse.Options{Store: st, Log: log, Now: func() time.Time { return now }})
	if err := detector.DetectOnce(ctx); err != nil || detector.GapTenantsSeen() != 0 {
		t.Fatalf("no gap: err %v, seen %d", err, detector.GapTenantsSeen())
	}
	payload, err := json.Marshal(projections.CredentialUsageGap{From: now.Add(-10 * time.Minute), To: now.Add(-5 * time.Minute), Dropped: 7})
	if err != nil {
		t.Fatal(err)
	}
	ev, err := log.Append(ctx, events.Event{Type: projections.EventCredentialUsageGap, TenantID: misuseTenant, Data: payload})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.proj.Apply(ctx, ev); err != nil {
		t.Fatal(err)
	}
	if err := detector.DetectOnce(ctx); err != nil || detector.GapTenantsSeen() != 1 {
		t.Fatalf("with a gap: err %v, seen %d, want 1", err, detector.GapTenantsSeen())
	}
}
