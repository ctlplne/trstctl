// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/ca/letsencrypt"
	"trstctl.com/trstctl/internal/ca/letsencrypt/acmefake"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	acmesrv "trstctl.com/trstctl/internal/protocols/acme"
)

// externalOrderRow reads the one external CA order of the tenant.
func externalOrderRow(t *testing.T, h *servedHarness) (status string, attempts int, dueIn float64) {
	t.Helper()
	if err := h.store.SystemPool().QueryRow(t.Context(), `SELECT status, attempts, extract(epoch FROM next_attempt_at - now())
		FROM outbox WHERE tenant_id = $1 AND destination = 'external-ca.issue'`, h.tenant).Scan(&status, &attempts, &dueIn); err != nil {
		t.Fatal(err)
	}
	return status, attempts, dueIn
}

func waitFor(t *testing.T, what string, within time.Duration, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("%s not within %s", what, within)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func queueExternalOrder(t *testing.T, h *servedHarness, authorityID, name string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = h.srv.externalCAs.IssueExternalCA(ctx, h.tenant, authorityID, "waiting-"+name, "waiting-"+name,
		api.ExternalCAIssueRequest{CSRDER: externalCACSR(t, name), DNSNames: []string{name}, KeyOrigin: "requester"})
}

// A CA that says "come back later" is obeyed: the attempt ends at once, the
// order says so, no attempt is spent however often it happens, and the order
// completes when the limit is over.
func TestServedExternalOrderComesBackWhenTheCAAsks(t *testing.T) {
	upstream, err := acmefake.NewServer()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(upstream.Close)
	upstream.LimitNewOrders(time.Hour)
	account, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(account.Destroy)
	plugin, err := letsencrypt.NewPluginWithRemoteAccountSigner("limited", upstream.DirectoryURL(), &http.Client{Timeout: 10 * time.Second}, account)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(plugin.Destroy)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.ExternalCAs = []ExternalCA{{ID: "limited", Type: "letsencrypt", TenantID: servedTestTenant, CA: plugin}}
	})
	startServedExternalCADispatcher(t, h)

	started := time.Now()
	queueExternalOrder(t, h, "limited", "limited.served.test")
	for round := 1; round <= 12; round++ {
		waitFor(t, "the answered attempt", 20*time.Second, func() bool {
			status, attempts, dueIn := externalOrderRow(t, h)
			return upstream.LimitedNewOrders() == round && status == "pending" && attempts == 0 && dueIn > 3500
		})
		if round < 12 {
			// The hour passes.
			if _, err := h.store.SystemPool().Exec(t.Context(), `UPDATE outbox SET next_attempt_at = now()
				WHERE tenant_id = $1 AND destination = 'external-ca.issue'`, h.tenant); err != nil {
				t.Fatal(err)
			}
		}
	}
	if took := time.Since(started); took > 2*time.Minute {
		t.Fatalf("twelve rate-limited attempts took %s; each must end at once", took)
	}
	var said string
	if err := h.store.SystemPool().QueryRow(t.Context(), `SELECT detail FROM external_ca_order_notes WHERE tenant_id = $1`,
		h.tenant).Scan(&said); err != nil || !strings.Contains(said, "come back later") || !strings.Contains(said, "tries again after 20") ||
		!strings.Contains(said, "too many new orders") {
		t.Fatalf("the order keeps %q (%v)", said, err)
	}
	upstream.LimitNewOrders(0)
	if _, err := h.store.SystemPool().Exec(t.Context(), `UPDATE outbox SET next_attempt_at = now()
		WHERE tenant_id = $1 AND destination = 'external-ca.issue'`, h.tenant); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the certificate", 30*time.Second, func() bool {
		status, _, _ := externalOrderRow(t, h)
		return status == "delivered"
	})
}

// recordView shows the fixture's records, or nothing while hidden.
type recordView struct {
	records *servedDNSWebhookFixture
	hidden  atomic.Bool
	looks   atomic.Int32
}

func (v *recordView) LookupTXT(ctx context.Context, name string) ([]string, error) {
	v.looks.Add(1)
	if v.hidden.Load() {
		return nil, nil
	}
	return v.records.LookupTXT(ctx, name)
}

// A stop does not wait for a DNS record: the waiting order spends no attempt,
// its record is removed, and the next start completes it.
func TestServedStopWhileAnOrderWaitsForDNS(t *testing.T) {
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
	dns := newServedDNSWebhookFixture(t, "stop-webhook-token")
	view := &recordView{records: dns}
	view.hidden.Store(true)
	holder := &upstreamDVHolder{}
	binding := holder.bind("ca.stop.test", "stopping")
	plugin, err := letsencrypt.NewPluginWithRemoteAccountSigner("stopping", upstream.DirectoryURL(), &http.Client{Timeout: 10 * time.Second},
		account, letsencrypt.WithChallengeSolver(binding), letsencrypt.WithDVObserver(binding))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(plugin.Destroy)
	secrets := withSecretsEnabled(t, nil)
	authorities := func(d *Deps) {
		d.ExternalCAs = []ExternalCA{{ID: "stopping", Type: "letsencrypt", TenantID: servedTestTenant, UpstreamDNS01: true, CA: plugin}}
		d.UpstreamDV = holder
		withDNS01LoopbackEgress(d)
	}
	h := newOperatingServedHarness(t, config.Protocols{}, secrets, authorities, func(d *Deps) {
		d.Bulkhead = bulkhead.NewSet(config.Default().Bulkheads.Configs()...)
	})
	// seeAs makes a server read DNS from the fixture alone.
	seeAs := func(srv *Server) {
		srv.acmeDNS01.zones = nil
		srv.acmeDNS01.txtResolvers = []acmesrv.Resolver{view}
		srv.acmeDNS01.caaResolver = dns
		srv.acmeDNS01.propagationInterval = 100 * time.Millisecond
	}
	seeAs(h.srv)
	dns.setCAA("stop.test", []acmesrv.CAARecord{{Tag: "issue", Value: "ca.stop.test"}})
	token := seedScopedToken(t, h.store, h.tenant, "issuers:read", "issuers:write", "secrets:read", "secrets:write", "egress:private")
	if status, body := secretsReq(t, h, http.MethodPost, "/api/v1/secrets/store", token, map[string]any{
		"name": "dns/stop/bearer-token", "value": "stop-webhook-token"}); status != http.StatusCreated {
		t.Fatalf("store the webhook token: %d %s", status, body)
	}
	if status, body := secretsReq(t, h, http.MethodPost, "/api/v1/acme/dns-01/provider-configs", token, map[string]any{
		"name": "stop", "provider": "webhook", "zone": "stop.test", "config": map[string]any{"endpoint": dns.URL()},
		"credential_refs":        map[string]any{"bearer_token_ref": "secret://dns/stop/bearer-token"}, // #nosec G101 -- secret reference, no credential value (CWE-798)
		"allow_private_endpoint": true, "private_egress_cidrs": []string{serviceNowSinkCIDR(t, dns.URL())},
		"allowed_methods": []string{"dns-01"}, "allow_upstream_dv": true,
	}); status != http.StatusCreated {
		t.Fatalf("create the DNS provider: %d %s", status, body)
	}
	const record = "_acme-challenge.app.stop.test"
	published := func() int {
		values, _ := dns.LookupTXT(context.Background(), record)
		return len(values)
	}
	dispatch := func(srv *Server) (stop func()) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); srv.RunDispatcher(ctx) }()
		return func() { cancel(); <-done }
	}
	stop := dispatch(h.srv)
	queueExternalOrder(t, h, "stopping", "app.stop.test")
	waitFor(t, "the wait for the record", 30*time.Second, func() bool { return view.looks.Load() > 3 && published() == 1 })
	waitFor(t, "a wait without a database session", 10*time.Second, func() bool { return h.store.PoolStats()["lock"].Acquired == 0 })

	// What a stop does: the dispatcher ends, then what is queued is drained.
	started := time.Now()
	stop()
	h.srv.outbox.StopWaiting()
	drainCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := h.srv.Drain(drainCtx); err != nil {
		t.Fatalf("drain: %v", err)
	}
	if took := time.Since(started); took > 20*time.Second {
		t.Fatalf("the stop took %s while the provider's budget is two minutes", took)
	}
	if status, attempts, dueIn := externalOrderRow(t, h); status != "pending" || attempts != 0 || dueIn > 15 {
		t.Fatalf("after the stop the order is %s with %d attempts, due in %.0f s", status, attempts, dueIn)
	}
	if n := published(); n != 0 {
		t.Fatalf("the stop left %d records behind", n)
	}

	// The next start, with DNS showing the record.
	view.hidden.Store(false)
	deps := Deps{Store: h.store, Log: h.log, Signer: h.signer, SignAuthorizer: h.authz, CACertFile: h.caFile}
	secrets(&deps)
	authorities(&deps)
	deps.Bulkhead = bulkhead.NewSet(config.Default().Bulkheads.Configs()...)
	next, err := Build(context.Background(), deps)
	if err != nil {
		t.Fatalf("start again: %v", err)
	}
	cleanupServedServer(t, next)
	ts := httptest.NewServer(next.Handler())
	t.Cleanup(ts.Close)
	seeAs(next)
	t.Cleanup(dispatch(next))
	waitFor(t, "the certificate after the start", time.Minute, func() bool {
		status, _, _ := externalOrderRow(t, h)
		return status == "delivered"
	})
}
