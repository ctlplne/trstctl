// SPDX-License-Identifier: LicenseRef-trstctl-EE

package billing_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/ee/billing"
	"trstctl.com/trstctl/internal/usage"
)

// C0207: a gauge line is the period's peak, so a dip before the period end
// does not lower the figure, and the recount checks the closing sample at the
// instant it was taken, so a change between that sample and the period end is
// not a divergence. A bucket with no recorded instant is recounted at the end.
func TestC0207GaugeLineIsThePeakAndRecountsAtTheSampleInstant(t *testing.T) {
	store, cs := newBillingStoreOn(t, "billing_c0207_gauge_peak")
	billingHistory(t, cs)
	ctx := context.Background()
	end := time.Now().UTC().Truncate(time.Hour).Add(time.Hour)
	start := end.Add(-24 * time.Hour)
	bucket := end.Add(-time.Hour)

	// One application secret exists before the samples.
	receipt := func(name, action string, at time.Time) {
		t.Helper()
		if err := cs.WithTenant(ctx, quotaTenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO application_secret_mutation_receipts
				(tenant_id, event_id, semantic_sha256, request_binding, secret_name, action, result_version, result_created_at, result_updated_at, applied_at)
				VALUES ($1, gen_random_uuid(), repeat('a', 64), repeat('b', 64), $2, $3, 1, $4, $4, $4)`,
				quotaTenant, name, action, at)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	receipt("a", "create", start.Add(time.Minute))

	// The hour's samples read 5, then dip to 1 just before the period end.
	for _, v := range []int64{5, 1} {
		if err := store.SetGauge(ctx, quotaTenant, usage.MeterSecretsStored, bucket, v); err != nil {
			t.Fatal(err)
		}
	}
	// A secret created after the last sample but before the period end.
	receipt("late", "create", time.Now().UTC().Add(time.Second))

	records, err := store.Query(ctx, start, end, quotaTenant)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].Value != 5 || records[0].Closing != 1 || records[0].SampledAt.IsZero() {
		t.Fatalf("bucket = %+v, want peak 5 with closing sample 1 and its instant", records)
	}
	period := billing.EvidencePeriod{CustomerID: quotaTenant, Start: start, End: end}
	doc := billing.BuildEvidence(period, billing.Coverage{}, records, time.Now())
	if len(doc.Lines) != 1 || doc.Lines[0].Value != 5 {
		t.Fatalf("evidence lines = %+v, want the period peak 5", doc.Lines)
	}
	recon, err := billing.ReconcileEvidence(ctx, store, period, doc.Lines)
	if err != nil {
		t.Fatal(err)
	}
	var line billing.ReconciliationLine
	for _, r := range recon {
		if r.Meter == usage.MeterSecretsStored {
			line = r
		}
	}
	if !line.Checked || !line.Matches || line.Metered != 1 || line.EventHistory != 1 {
		t.Fatalf("recount = %+v, want the closing sample 1 matched at its own instant despite the later create", line)
	}

	// A bucket from before the sample instant was recorded is recounted at
	// the period end, as it always was.
	legacy := []billing.UsageRecord{{TenantID: quotaTenant, Meter: usage.MeterSecretsStored, Kind: billing.KindGauge, PeriodStart: bucket, Value: 1}}
	recon, err = billing.ReconcileEvidence(ctx, store, period, billing.BuildEvidence(period, billing.Coverage{}, legacy, time.Now()).Lines)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recon {
		if r.Meter == usage.MeterSecretsStored && (r.Matches || r.EventHistory != 2) {
			t.Fatalf("legacy recount = %+v, want the period-end stock 2 against the metered 1", r)
		}
	}
}
