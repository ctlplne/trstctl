// SPDX-License-Identifier: BUSL-1.1
package authmethod

import (
	"context"
	"encoding/json"
	"testing"

	"trstctl.com/trstctl/internal/auditsink"
)

type m0075Method struct{ principal string }

func (m0075Method) Name() string { return "m0075" }
func (m m0075Method) Authenticate(context.Context, []byte) (string, []string, error) {
	return m.principal, []string{"read"}, nil
}

// M0075: a principal with control characters still yields a JSON audit payload
// that names it.
func TestM0075SessionIssuedPayloadIsJSONForControlCharacters(t *testing.T) {
	const principal = "svc\x01\x7fname"
	rec := &auditsink.Recorder{}
	m, err := New(Config{TenantID: "t1", Audit: rec, Methods: []Method{m0075Method{principal}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Login(context.Background(), "m0075", []byte("x")); err != nil {
		t.Fatalf("Login: %v", err)
	}
	for _, r := range rec.Records() {
		if r.Type != "auth.session.issued" {
			continue
		}
		var got struct {
			Principal string `json:"principal"`
		}
		if err := json.Unmarshal(r.Data, &got); err != nil {
			t.Fatalf("payload is not JSON: %v: %q", err, r.Data)
		}
		if got.Principal != principal {
			t.Fatalf("principal = %q, want %q", got.Principal, principal)
		}
		return
	}
	t.Fatal("no auth.session.issued event recorded")
}
