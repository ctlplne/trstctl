// SPDX-License-Identifier: BUSL-1.1

package acmdisc_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/discovery/cloudcert/acmdisc"
)

// N0158: an endpoint that keeps returning the same page token ends the
// enumeration with an error instead of looping.
func TestN0158RepeatedPageTokenStopsEnumeration(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		_, _ = w.Write([]byte(`{"CertificateSummaryList":[],"NextToken":"same"}`))
	}))
	defer srv.Close()
	e, err := acmdisc.New(acmdisc.Config{Region: "us-east-1", Endpoint: srv.URL, AccessKeyID: "AKID", SecretAccessKey: "SECRET", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Enumerate(context.Background()); err == nil || !strings.Contains(err.Error(), "repeated a page token") {
		t.Fatalf("Enumerate = %v", err)
	}
	if calls > 3 {
		t.Fatalf("the enumeration made %d calls", calls)
	}
}
