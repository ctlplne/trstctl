// SPDX-License-Identifier: BUSL-1.1
package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// TestC0482ADCSPostureIsReplacedPerSource: a sweep of one source that reports
// another source's label (a shared CA name, or the "unattributed" fallback)
// leaves the other source's templates and enrollment services in place, and a
// source whose label changes leaves no rows behind under the old label.
func TestC0482ADCSPostureIsReplacedPerSource(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	seedTwoTenants(t, st)
	at := time.Now().UTC().Truncate(time.Second)
	apply := func(source, domain, relay, template, severity string) {
		t.Helper()
		if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return st.ApplyADCSPostureObservedForSourceTx(ctx, tx, tenantA, source, domain, relay,
				[]store.ADCSTemplatePosture{{Template: template, WorstSeverity: severity}},
				[]store.ADCSEnrollmentServicePosture{{Service: domain, AgentRestrictionState: "unobserved"}}, at)
		}); err != nil {
			t.Fatalf("apply %s/%s: %v", source, domain, err)
		}
	}
	type key struct{ source, domain, name string }
	read := func() (map[key]string, map[key]bool) {
		t.Helper()
		templates, err := st.ListADCSTemplatePosture(ctx, tenantA, 100)
		if err != nil {
			t.Fatal(err)
		}
		services, err := st.ListADCSEnrollmentServicePosture(ctx, tenantA, 100)
		if err != nil {
			t.Fatal(err)
		}
		tpl, svc := map[key]string{}, map[key]bool{}
		for _, row := range templates {
			tpl[key{row.SourceID, row.Domain, row.Template}] = row.WorstSeverity
		}
		for _, row := range services {
			svc[key{row.SourceID, row.Domain, row.Service}] = true
		}
		return tpl, svc
	}

	apply("source-b", "CORP-CA", "relay-b", "Dangerous", "critical")
	// Source A's relay names source B's CA and reports a clean inventory.
	apply("source-a", "CORP-CA", "relay-a", "Clean", "")
	tpl, svc := read()
	if tpl[key{"source-b", "CORP-CA", "Dangerous"}] != "critical" || !svc[key{"source-b", "CORP-CA", "CORP-CA"}] {
		t.Fatalf("source A's sweep replaced source B's posture: templates=%v services=%v", tpl, svc)
	}
	if _, ok := tpl[key{"source-a", "CORP-CA", "Clean"}]; !ok || len(tpl) != 2 || len(svc) != 2 {
		t.Fatalf("both sources' rows should stand side by side: templates=%v services=%v", tpl, svc)
	}

	// Source A's label changes: nothing stays under the old one.
	apply("source-a", "OTHER-CA", "relay-a", "Clean", "")
	tpl, svc = read()
	if _, stale := tpl[key{"source-a", "CORP-CA", "Clean"}]; stale || len(tpl) != 2 || len(svc) != 2 {
		t.Fatalf("a changed label left stale rows: templates=%v services=%v", tpl, svc)
	}

	// A row recorded before posture was kept per source is replaced by the
	// first sweep that reports its label, and by no other.
	if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return st.ApplyADCSPostureObservedTx(ctx, tx, tenantA, "LEGACY-CA", "relay-old",
			[]store.ADCSTemplatePosture{{Template: "Old", WorstSeverity: "high"}}, nil, at)
	}); err != nil {
		t.Fatal(err)
	}
	apply("source-b", "CORP-CA", "relay-b", "Dangerous", "critical")
	if tpl, _ = read(); tpl[key{"", "LEGACY-CA", "Old"}] != "high" {
		t.Fatalf("a sweep of another label removed the unsourced row: %v", tpl)
	}
	apply("source-a", "LEGACY-CA", "relay-a", "New", "")
	if tpl, _ = read(); len(tpl) != 2 || tpl[key{"source-b", "CORP-CA", "Dangerous"}] != "critical" {
		t.Fatalf("after the label's first sweep: %v", tpl)
	}
	if _, stale := tpl[key{"", "LEGACY-CA", "Old"}]; stale {
		t.Fatalf("the unsourced row outlived the first sweep of its label: %v", tpl)
	}
}
