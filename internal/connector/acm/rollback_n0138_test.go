// SPDX-License-Identifier: BUSL-1.1

package acm_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/acm"
)

// TestN0138RollbackBoundsEmptyPagesWithContinuationToken pins that a target
// that answers every ListCertificates page empty with a fresh NextToken ends
// the rollback after a bounded number of pages.
func TestN0138RollbackBoundsEmptyPagesWithContinuationToken(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n > 5000 {
			http.Error(w, "runaway", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		_, _ = w.Write([]byte(`{"CertificateSummaryList":[],"NextToken":"t` + string(rune('a'+n%26)) + string(rune('A'+(n/26)%26)) + string(rune('0'+(n/676)%10)) + `"}`))
	}))
	defer srv.Close()
	c := acm.New("us-east-1", acm.Credentials{AccessKeyID: accessKey, SecretAccessKey: []byte(secretKey)},
		acm.WithEndpoint(srv.URL), acm.WithListener(listenerARN))
	ops := connector.NewHTTPOps(srv.Client())
	_, err := connector.RunRollback(context.Background(), c, ops, connector.Rollback{Target: "web-listener", PredecessorFingerprint: "aa"})
	if !errors.Is(err, connector.ErrNoPredecessorInstalled) {
		t.Fatalf("rollback = %v; want ErrNoPredecessorInstalled", err)
	}
	if got := calls.Load(); got > 60 {
		t.Fatalf("rollback made %d page requests; want a bounded count", got)
	}
}
