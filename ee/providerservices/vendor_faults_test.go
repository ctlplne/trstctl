// SPDX-License-Identifier: LicenseRef-trstctl-EE

package providerservices_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/ee/providerservices"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// vendorFaults stands in front of a vendor stand-in and fails the writes the
// way every one of these vendors documents: a refusal (403), throttling (429
// with Retry-After) and an answer that comes late. Sign-ins and reads pass, so
// each failure lands on the write itself.
type vendorFaults struct {
	URL string

	mu        sync.Mutex
	refusing  bool
	throttle  int
	delay     time.Duration
	forwarded int
	answered  int // refusals and throttles this proxy gave
}

// newVendorFaults fronts upstream and keeps its path.
func newVendorFaults(t *testing.T, upstream string) *vendorFaults {
	t.Helper()
	target, err := url.Parse(upstream)
	if err != nil {
		t.Fatal(err)
	}
	f := &vendorFaults{}
	proxy := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.Out.URL.Scheme, r.Out.URL.Host, r.Out.Host = target.Scheme, target.Host, target.Host
	}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !vendorWrite(r) {
			proxy.ServeHTTP(w, r)
			return
		}
		f.mu.Lock()
		refusing, throttled, delay := f.refusing, f.throttle > 0, f.delay
		switch {
		case refusing:
			f.answered++
		case throttled:
			f.throttle--
			f.answered++
		default:
			f.forwarded++
		}
		f.mu.Unlock()
		switch {
		case refusing:
			http.Error(w, `{"error":"not permitted"}`, http.StatusForbidden)
		case throttled:
			w.Header().Set("Retry-After", "1")
			http.Error(w, `{"error":"too many requests"}`, http.StatusTooManyRequests)
		default:
			time.Sleep(delay)
			proxy.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	f.URL = srv.URL + target.Path
	return f
}

// vendorWrite reports a request that changes something at a vendor. Sign-ins
// and the query endpoints are POSTs that change nothing.
func vendorWrite(r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return false
	}
	path := strings.ToLower(r.URL.Path)
	return !strings.Contains(path, "token") && !strings.Contains(path, "auth") && !strings.HasSuffix(path, "/query")
}

func (f *vendorFaults) refuse(on bool) { f.with(func() { f.refusing = on }) }

func (f *vendorFaults) throttleWrites(n int) { f.with(func() { f.throttle = n }) }

func (f *vendorFaults) late(d time.Duration) { f.with(func() { f.delay = d }) }

func (f *vendorFaults) counts() (forwarded, answered int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.forwarded, f.answered
}

func (f *vendorFaults) with(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

// mapToCompany maps a customer to its company in a target.
func mapToCompany(t *testing.T, h *servedHarness, tenant, target, company string) {
	t.Helper()
	if _, err := h.store.SystemPool().Exec(context.Background(), `INSERT INTO provider_billing_companies (tenant_id, target_id, external_company_id, mapped_by, mapped_at)
		VALUES ($1, $2, $3, 'operator@example.test', now())
		ON CONFLICT (tenant_id, target_id) DO UPDATE SET external_company_id = EXCLUDED.external_company_id`, tenant, target, company); err != nil {
		t.Fatal(err)
	}
}

// drainDue drains the queue, bringing waiting retries forward, until done.
func drainDue(t *testing.T, h *servedHarness, what string, done func() bool) {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(90 * time.Second)
	for !done() {
		if _, err := h.store.SystemPool().Exec(ctx, `UPDATE outbox SET next_attempt_at = now() WHERE status = 'pending' AND destination LIKE 'provider.%'`); err != nil {
			t.Fatal(err)
		}
		if err := h.srv.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s did not happen", what)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// provePeriodOutages sends one customer's usage through a vendor that refuses,
// throttles and answers late. base is a period that the target accepts; later
// periods with other figures are queued from it.
func provePeriodOutages(t *testing.T, h *servedHarness, faults *vendorFaults, base projections.BillingSyncPushEvent) {
	t.Helper()
	ctx := context.Background()
	company, mapped, err := h.store.BillingCompanyFor(ctx, h.tenant, base.TargetID)
	if err != nil || !mapped {
		t.Fatalf("mapping of %s = %v %v", base.TargetID, mapped, err)
	}
	// The later periods are days right after base's start, so that they are newer
	// than everything delivered and still inside the customer's contract.
	period := func(day int, add int64) projections.BillingSyncPushEvent {
		p := base
		p.ExternalCompanyID = company
		p.PeriodStart = base.PeriodStart.AddDate(0, 0, day)
		p.PeriodEnd = p.PeriodStart.AddDate(0, 0, 1)
		p.EvidenceDigest = fmt.Sprintf("sha256:outage-%d", day)
		p.Lines = append([]projections.BillingUsageLine(nil), base.Lines...)
		for i := range p.Lines {
			p.Lines[i].Value += add
		}
		if queued, err := h.orch.QueueBillingSyncPush(ctx, h.tenant, p); err != nil || !queued {
			t.Fatalf("queue day %d = %v %v", day, queued, err)
		}
		return p
	}
	status := func(p projections.BillingSyncPushEvent) string {
		row, found, err := h.store.BillingSyncPushFor(ctx, h.tenant, p.TargetID, p.PeriodStart)
		if err != nil || !found {
			t.Fatalf("period %s: found=%v err=%v", p.PeriodStart, found, err)
		}
		return row.Status
	}
	delivered := func(p projections.BillingSyncPushEvent) {
		drainDue(t, h, "the delivery of "+p.EvidenceDigest, func() bool { return status(p) == store.BillingSyncDelivered })
	}

	// Refused: nothing is written and nothing is recorded as done; the period
	// goes out once the vendor allows it.
	before, refusedBefore := faults.counts()
	faults.refuse(true)
	refused := period(1, 11)
	drainDue(t, h, "a refused write", func() bool { _, answered := faults.counts(); return answered > refusedBefore })
	if after, _ := faults.counts(); after != before || status(refused) != store.BillingSyncQueued {
		t.Fatalf("a refused period reads %s after %d writes", status(refused), after-before)
	}
	faults.refuse(false)
	delivered(refused)

	_, throttledBefore := faults.counts()
	faults.throttleWrites(1)
	delivered(period(2, 23))
	if _, answered := faults.counts(); answered != throttledBefore+1 {
		t.Fatalf("the vendor throttled %d writes, want one", answered-throttledBefore)
	}

	faults.late(2 * time.Second)
	defer faults.late(0)
	delivered(period(3, 37))
}

// proveTicketOutages opens tickets for one customer while the vendor refuses and
// throttles. tickets counts what the stand-in holds.
func proveTicketOutages(t *testing.T, h *servedHarness, faults *vendorFaults, target string, tickets func() int) {
	t.Helper()
	ctx := context.Background()
	company, mapped, err := h.store.BillingCompanyFor(ctx, h.tenant, target)
	if err != nil || !mapped {
		t.Fatalf("mapping of %s = %v %v", target, mapped, err)
	}
	queue := func(key string) {
		if _, err := h.orch.QueuePSATicketAlert(ctx, h.tenant, providerTicketAlert(target, company, key)); err != nil {
			t.Fatalf("queue ticket %s: %v", key, err)
		}
	}
	status := func(key string) string {
		row, found, err := h.store.PSATicketFor(ctx, h.tenant, target, key)
		if err != nil || !found {
			t.Fatalf("ticket %s: found=%v err=%v", key, found, err)
		}
		return row.Status
	}
	opened := func(key string) {
		drainDue(t, h, "the ticket "+key, func() bool { return status(key) == store.PSATicketOpen })
	}

	held := tickets()
	_, refusedBefore := faults.counts()
	faults.refuse(true)
	queue("outage:refused")
	drainDue(t, h, "a refused ticket write", func() bool { _, answered := faults.counts(); return answered > refusedBefore })
	if got := status("outage:refused"); got != store.PSATicketOpening || tickets() != held {
		t.Fatalf("a refused ticket reads %s with %d tickets, want opening and %d", got, tickets(), held)
	}
	faults.refuse(false)
	opened("outage:refused")

	faults.throttleWrites(1)
	queue("outage:throttled")
	opened("outage:throttled")
	if tickets() != held+2 {
		t.Fatalf("a refused and a throttled ticket made %d tickets, want %d", tickets()-held, 2)
	}
}

func providerTicketAlert(target, company, key string) providerservices.PSATicketAlert {
	return providerservices.PSATicketAlert{TargetID: target, AlertKey: key, Kind: notify.KindRenewalFailed, ExternalCompanyID: company,
		Summary: "Renewal failed: " + key, Note: "The CA was not reachable.", AlertRef: key}
}
