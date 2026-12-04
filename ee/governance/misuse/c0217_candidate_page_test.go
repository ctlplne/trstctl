// SPDX-License-Identifier: LicenseRef-trstctl-EE

package misuse_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/projections"
)

// C0217: one token leasing from many new networks fills at most one candidate
// row per day, so a later token's first lease from a new network is still read.
func TestC0217NoisyTokenDoesNotFillTheCandidatePage(t *testing.T) {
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
	hour := time.Now().UTC().Truncate(time.Hour)
	const lease = projections.CredentialActionLeaseRequest
	for _, token := range []string{"noise", "quiet"} {
		for day := 5; day >= 2; day-- {
			f.use(token, "10.0.0.0/24", lease, hour.AddDate(0, 0, -day), 1)
		}
	}
	for i := 0; i < 110; i++ {
		f.use("noise", fmt.Sprintf("10.9.%d.0/24", i), lease, hour.Add(-time.Hour), 1)
	}
	f.use("quiet", "10.8.0.0/24", lease, hour, 1)
	got, err := st.NewSourceUses(ctx, misuseTenant, lease, hour.Add(-2*time.Hour), 3, 100)
	if err != nil {
		t.Fatal(err)
	}
	perToken := map[string]int{}
	for _, u := range got {
		perToken[u.CredentialID]++
	}
	if perToken["noise"] != 1 || perToken["quiet"] != 1 {
		t.Fatalf("candidates per token = %v, want one each", perToken)
	}
}
