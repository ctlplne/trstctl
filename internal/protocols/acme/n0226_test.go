// SPDX-License-Identifier: BUSL-1.1

package acme

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

type failingOrderLimiter struct{}

func (failingOrderLimiter) AllowNewOrder(context.Context, string, string, int) (bool, time.Duration, error) {
	return false, 0, errors.New(`store: set tenant search_path: pq host=10.1.2.3 user=trstctl_app SQLSTATE 57P01`)
}

func (failingOrderLimiter) AllowAccountMutation(context.Context, string, string, int) (bool, time.Duration, error) {
	return true, 0, nil
}

// N0226: a limiter store error is diagnosed server-side, not written to the
// problem detail.
func TestN0226NewOrderDoesNotLeakLimiterError(t *testing.T) {
	srv := New(nil, AcceptAll{}).WithQuota(QuotaConfig{
		MaxNewOrdersPerAccount: 5, MaxNewOrdersPerSource: 10, SourceWindow: time.Minute,
	}).WithAccountOrderLimiter(failingOrderLimiter{})
	acct := &account{url: "http://ca.test/acme/acct/a", status: statusValid}
	rec := createQuotaOrder(t, srv, acct, "leak.example.test")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	for _, leak := range []string{"SQLSTATE", "search_path", "10.1.2.3", "trstctl_app"} {
		if strings.Contains(rec.Body.String(), leak) {
			t.Fatalf("response leaks %q: %s", leak, rec.Body.String())
		}
	}
}
