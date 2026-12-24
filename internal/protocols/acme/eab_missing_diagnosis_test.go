// SPDX-License-Identifier: BUSL-1.1

package acme_test

import (
	"bytes"
	"context"
	"net/http/httptest"
	"sync"
	"testing"

	xacme "golang.org/x/crypto/acme"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/crypto/acmekey"
	"trstctl.com/trstctl/internal/enrollmentdiag"
	acmesrv "trstctl.com/trstctl/internal/protocols/acme"
)

// A newAccount without the external account binding that the server requires
// is a refusal the operator sees: step, cause and remedy, like the others.
func TestMissingExternalAccountBindingIsDiagnosed(t *testing.T) {
	builtin, err := ca.NewBuiltin("trstctl ACME EAB CA")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var got []enrollmentdiag.Diagnosis
	srv := acmesrv.New(builtin, acmesrv.AcceptAll{})
	srv.SetFailureDiagnosis(func(_ context.Context, d enrollmentdiag.Diagnosis) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, d)
	})
	if _, err := srv.WithExternalAccountBindings(true, []acmesrv.ExternalAccountBindingKey{{
		KeyID: "kid-1", HMACKey: bytes.Repeat([]byte{0x42}, 32),
	}}); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	client, err := acmekey.NewRSAClient(ts.URL + "/directory")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Register(context.Background(), &xacme.Account{}, xacme.AcceptTOS); err == nil {
		t.Fatal("an account without a binding registered on an EAB-required server")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("want one diagnosis for the refused registration, got %d", len(got))
	}
	d := got[0]
	if d.Protocol != enrollmentdiag.ProtocolACME || d.Step != enrollmentdiag.StepAccount || d.Cause != enrollmentdiag.CauseEABUnauthorized || d.Remediation == "" {
		t.Fatalf("diagnosis = %+v", d)
	}
}
