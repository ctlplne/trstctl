// SPDX-License-Identifier: BUSL-1.1

package egress_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/dns/akamai"
	"trstctl.com/trstctl/internal/dns/azuredns"
	"trstctl.com/trstctl/internal/dns/googledns"
	"trstctl.com/trstctl/internal/dns/ns1"
	"trstctl.com/trstctl/internal/dns/route53"
	"trstctl.com/trstctl/internal/dns/ultradns"
)

// A credential that may write a zone and not read it is a common least-privilege setup, and
// was enough before the providers kept the values beside their own. It must stay enough: a
// refused read may not stop the renewals of an installation that was upgraded.
func TestACredentialThatMayOnlyWriteStillPublishesAndRemoves(t *testing.T) {
	const name, value = "_acme-challenge.app.example.com", "own-value"
	var reads int
	var writes []string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			reads++
			http.Error(w, "not authorized to read", http.StatusForbidden)
			return
		}
		body, _ := io.ReadAll(r.Body)
		writes = append(writes, r.Method+" "+string(body))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(api.Close)
	key := []byte("test-credential") // #nosec G101 -- fabricated (CWE-798)
	for provider, p := range map[string]interface {
		PresentTXT(ctx context.Context, name, value string) error
		CleanupTXT(ctx context.Context, name, value string) error
	}{
		"route53":   route53.New("Z1", route53.Credentials{AccessKeyID: "AKID", SecretAccessKey: key}, route53.WithEndpoint(api.URL), route53.WithHTTPClient(api.Client())),
		"googledns": googledns.New("project", "zone", googledns.Credentials{BearerToken: key}, googledns.WithEndpoint(api.URL), googledns.WithHTTPClient(api.Client())),
		"azuredns":  azuredns.New("subscription", "group", "example.com", azuredns.Credentials{BearerToken: key}, azuredns.WithEndpoint(api.URL), azuredns.WithHTTPClient(api.Client())),
		"ns1":       ns1.New("example.com", ns1.Credentials{APIKey: key}, ns1.WithEndpoint(api.URL), ns1.WithHTTPClient(api.Client())),
		"akamai": akamai.New("example.com", akamai.Credentials{ClientToken: key, ClientSecret: key, AccessToken: key},
			akamai.WithEndpoint(api.URL), akamai.WithHTTPClient(api.Client())),
		"ultradns": ultradns.New("example.com", ultradns.Credentials{BearerToken: key}, ultradns.WithEndpoint(api.URL), ultradns.WithHTTPClient(api.Client())),
	} {
		t.Run(provider, func(t *testing.T) {
			reads, writes = 0, nil
			if err := p.PresentTXT(t.Context(), name, value); err != nil {
				t.Fatalf("publish: %v", err)
			}
			if err := p.CleanupTXT(t.Context(), name, value); err != nil {
				t.Fatalf("remove: %v", err)
			}
			if reads != 2 || len(writes) != 2 || !strings.Contains(writes[0], value) {
				t.Fatalf("%d reads, writes %q", reads, writes)
			}
		})
	}
}
