// SPDX-License-Identifier: BUSL-1.1

package bigip

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const n0168Credential = "n0168-test"

// N0168: a profile collection larger than the bound fails the read instead of
// being held whole.
func TestN0168ProfileCollectionIsBounded(t *testing.T) {
	var body strings.Builder
	body.WriteString(`{"items":[`)
	for i := 0; i <= maxProfiles; i++ {
		if i > 0 {
			body.WriteByte(',')
		}
		fmt.Fprintf(&body, `{"fullPath":"/Common/p%d"}`, i)
	}
	body.WriteString(`]}`)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body.String()))
	}))
	t.Cleanup(srv.Close)
	r, err := New(Config{BaseURL: srv.URL, Token: n0168Credential, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Listeners(t.Context()); err == nil || !strings.Contains(err.Error(), "client SSL profiles") {
		t.Fatalf("Listeners = %v", err)
	}
}
