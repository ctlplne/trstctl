// SPDX-License-Identifier: BUSL-1.1

package egress_test

import (
	"errors"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/dns/cloudflare"
	"trstctl.com/trstctl/internal/dns/egress"
	"trstctl.com/trstctl/internal/dns/webhook"
)

type countingDoer struct{ calls int }

func (d *countingDoer) Do(r *http.Request) (*http.Response, error) {
	if r.URL.Host != "" {
		d.calls++
	}
	return nil, errors.New("stub transport")
}

// N0175: the provider endpoint setters apply the same scheme rule as Validate,
// so a direct option cannot send credentials over plain http to a public host.
func TestN0175ProviderEndpointSettersRefusePlainHTTPPublicHost(t *testing.T) {
	if err := egress.CheckEndpointScheme("http://dns.example.com"); err == nil {
		t.Fatal("public http endpoint accepted")
	}
	if err := egress.CheckEndpointScheme("http://127.0.0.1:8080"); err != nil {
		t.Fatalf("lab http endpoint refused: %v", err)
	}
	d := &countingDoer{}
	hook := webhook.New("http://dns.example.com", webhook.Credentials{}, webhook.WithHTTPClient(d))
	if err := hook.PresentTXT(t.Context(), "_acme-challenge.example.test", "v"); err == nil {
		t.Fatal("webhook presented over public http")
	}
	cf := cloudflare.New("zone", cloudflare.Credentials{}, cloudflare.WithHTTPClient(d),
		cloudflare.WithEndpoint("http://dns.example.com"))
	if err := cf.PresentTXT(t.Context(), "_acme-challenge.example.test", "v"); err == nil {
		t.Fatal("cloudflare presented over public http")
	}
	if d.calls != 0 {
		t.Fatalf("%d requests carried a host from a refused endpoint", d.calls)
	}
}
