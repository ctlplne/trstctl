// SPDX-License-Identifier: BUSL-1.1

package server

// An order that waits for DNS has asked the CA for nothing that it could still
// act on, so it does not keep its organization from being suspended or erased,
// however long the customer's own DNS provider entry lets it wait.

import (
	"context"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/ca/letsencrypt"
	"trstctl.com/trstctl/internal/ca/letsencrypt/acmefake"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	acmesrv "trstctl.com/trstctl/internal/protocols/acme"
)

func TestServedOrderWaitingForDNSDoesNotHoldUpASuspension(t *testing.T) {
	upstream, err := acmefake.NewServer()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(upstream.Close)
	upstream.RequireDomainValidation("", false)
	account, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(account.Destroy)
	dns := newServedDNSWebhookFixture(t, "waiting-webhook-token")
	view := &recordView{records: dns}
	view.hidden.Store(true) // the customer's zone never shows the record
	holder := &upstreamDVHolder{}
	binding := holder.bind("ca.hold.test", "holding")
	plugin, err := letsencrypt.NewPluginWithRemoteAccountSigner("holding", upstream.DirectoryURL(), &http.Client{Timeout: 10 * time.Second},
		account, letsencrypt.WithChallengeSolver(binding), letsencrypt.WithDVObserver(binding))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(plugin.Destroy)
	h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) {
		d.ExternalCAs = []ExternalCA{{ID: "holding", Type: "letsencrypt", TenantID: servedTestTenant, UpstreamDNS01: true, CA: plugin}}
		d.UpstreamDV = holder
		withDNS01LoopbackEgress(d)
		d.Bulkhead = bulkhead.NewSet(config.Default().Bulkheads.Configs()...)
	})
	h.srv.acmeDNS01.zones = nil
	h.srv.acmeDNS01.txtResolvers = []acmesrv.Resolver{view}
	h.srv.acmeDNS01.caaResolver = dns
	h.srv.acmeDNS01.propagationInterval = 100 * time.Millisecond
	dns.setCAA("hold.test", []acmesrv.CAARecord{{Tag: "issue", Value: "ca.hold.test"}})
	token := seedScopedToken(t, h.store, h.tenant, "issuers:read", "issuers:write", "secrets:read", "secrets:write", "egress:private")
	if status, body := secretsReq(t, h, http.MethodPost, "/api/v1/secrets/store", token, map[string]any{
		"name": "dns/hold/bearer-token", "value": "waiting-webhook-token"}); status != http.StatusCreated {
		t.Fatalf("store the webhook token: %d %s", status, body)
	}
	if status, body := secretsReq(t, h, http.MethodPost, "/api/v1/acme/dns-01/provider-configs", token, map[string]any{
		"name": "hold", "provider": "webhook", "zone": "hold.test",
		"config":                 map[string]any{"endpoint": dns.URL(), "propagation_timeout_seconds": 3600},
		"credential_refs":        map[string]any{"bearer_token_ref": "secret://dns/hold/bearer-token"}, // #nosec G101 -- secret reference, no credential value (CWE-798)
		"allow_private_endpoint": true, "private_egress_cidrs": []string{serviceNowSinkCIDR(t, dns.URL())},
		"allowed_methods": []string{"dns-01"}, "allow_upstream_dv": true,
	}); status != http.StatusCreated {
		t.Fatalf("create the DNS provider: %d %s", status, body)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); h.srv.RunDispatcher(ctx) }()
	stop := func() { cancel(); h.srv.outbox.StopWaiting(); <-done }
	defer stop()
	queueExternalOrder(t, h, "holding", "app.hold.test")
	waitFor(t, "the wait for the record", 30*time.Second, func() bool { return view.looks.Load() > 3 })

	// What Service.Suspend asks before it changes anything (ee/provider/service.go).
	var last error
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		last = h.store.WithTenantServiceBarrier(t.Context(), h.tenant, func(ctx context.Context) error {
			return h.store.RequireTenantAgentWorkQuiescent(ctx, h.tenant)
		})
		if last == nil {
			return // repaired: the wait makes room for the suspension
		}
	}
	t.Errorf("for 20 seconds the organization could not be suspended (%v); its order goes on waiting for an hour, as the customer set it", last)
}
