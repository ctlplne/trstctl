// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestN0084CreateSeedIsFreshPerInstanceUnlessConfigured(t *testing.T) {
	a, err := createIdempotencySeed(types.StringNull())
	if err != nil {
		t.Fatal(err)
	}
	b, err := createIdempotencySeed(types.StringUnknown())
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("two creates share an idempotency seed")
	}
	if got, _ := createIdempotencySeed(types.StringValue("explicit")); got != "explicit" {
		t.Fatalf("configured seed = %q", got)
	}
}

func TestN0084ReplacedCertificateGetsANewIdempotencyKey(t *testing.T) {
	srv := terraformAcceptanceServer(t)
	t.Cleanup(srv.Close)
	client, err := NewClient(ClientConfig{Endpoint: srv.URL, Token: "tok-test", Tenant: "tenant-a", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	res := &pkiCertificateResource{client: client}
	plan := pkiCertificateResourceModel{CommonName: types.StringValue("svc.example.test"), ServerSideKey: types.BoolValue(true), TTLSeconds: types.Int64Value(600)}
	_, first, _, err := res.issue(t.Context(), plan, "create")
	if err != nil {
		t.Fatal(err)
	}
	_, second, _, err := res.issue(t.Context(), plan, "create")
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("a re-created certificate reused the previous idempotency seed")
	}
}
