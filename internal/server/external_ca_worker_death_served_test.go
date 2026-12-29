// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/ca/letsencrypt"
	"trstctl.com/trstctl/internal/ca/letsencrypt/acmefake"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/acmekey"
	acmesrv "trstctl.com/trstctl/internal/protocols/acme"
	"trstctl.com/trstctl/internal/store"
)

// dyingWorker is a second control plane over the same database and log, with
// its own database connections. kill takes those away: from then on it can
// neither renew its lease nor record anything, as a process that is gone.
type dyingWorker struct {
	srv   *Server
	store *store.Store
	kill  func()
}

func startDyingWorker(t *testing.T, h *servedHarness, options ...func(*Deps)) *dyingWorker {
	t.Helper()
	own, err := store.Open(context.Background(), serverTestPostgresDSN(t))
	if err != nil {
		t.Fatalf("open the worker's own store: %v", err)
	}
	deps := Deps{Store: own, Log: h.log, Signer: h.signer, SignAuthorizer: h.authz, CACertFile: h.caFile}
	for _, option := range options {
		option(&deps)
	}
	deps.Bulkhead = bulkhead.NewSet(config.Default().Bulkheads.Configs()...)
	srv, err := Build(context.Background(), deps)
	if err != nil {
		t.Fatalf("start the worker: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); srv.RunDispatcher(ctx) }()
	worker := &dyingWorker{srv: srv, store: own}
	closed := make(chan struct{})
	var killed bool
	worker.kill = func() {
		if killed {
			return
		}
		killed = true
		// Close refuses new connections at once and waits for those in use.
		go func() { own.Close(); close(closed) }()
		time.Sleep(100 * time.Millisecond)
		cancel()
		<-done
	}
	t.Cleanup(func() {
		worker.kill()
		select {
		case <-closed:
		case <-time.After(time.Minute):
			t.Log("the dead worker still holds a connection")
		}
	})
	return worker
}

// The next worker takes an order up by itself when the dead one's lease ends,
// as long as no certificate had been asked for. It asks the CA for exactly one.
// Once the request that creates a certificate has begun, the order is held for
// evidence or a person, and the CA is not asked again.
func TestServedExternalOrderAfterItsWorkerDies(t *testing.T) {
	for _, phase := range []string{"while waiting for DNS", "during the request for the certificate"} {
		t.Run(phase, func(t *testing.T) {
			upstream, err := acmefake.NewServer()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(upstream.Close)
			upstream.RequireDomainValidation("", false)
			finalizing := make(chan struct{}, 1)
			waitingForDNS := phase == "while waiting for DNS"
			if !waitingForDNS {
				upstream.OnFinalize(func(_ http.ResponseWriter, r *http.Request) bool {
					_, _ = io.Copy(io.Discard, r.Body)
					finalizing <- struct{}{}
					<-r.Context().Done() // the worker never hears the answer
					return true
				})
			}
			account, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(account.Destroy)
			dns := newServedDNSWebhookFixture(t, "death-webhook-token")
			dns.setCAA("death.test", []acmesrv.CAARecord{{Tag: "issue", Value: "ca.death.test"}})
			secrets := withSecretsEnabled(t, nil)
			// Each control plane has its own adapter, as two processes do.
			authorities := func(d *Deps) {
				holder := &upstreamDVHolder{}
				binding := holder.bind("ca.death.test", "dying")
				plugin, err := letsencrypt.NewPluginWithRemoteAccountSigner("dying", upstream.DirectoryURL(), &http.Client{Timeout: 20 * time.Second},
					account, letsencrypt.WithChallengeSolver(binding), letsencrypt.WithDVObserver(binding))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(plugin.Destroy)
				d.ExternalCAs = []ExternalCA{{ID: "dying", Type: "letsencrypt", TenantID: servedTestTenant, UpstreamDNS01: true, CA: plugin}}
				d.UpstreamDV = holder
				secrets(d)
				withDNS01LoopbackEgress(d)
			}
			h := newOperatingServedHarness(t, config.Protocols{}, authorities, func(d *Deps) {
				d.Bulkhead = bulkhead.NewSet(config.Default().Bulkheads.Configs()...)
			})
			seeAs := func(srv *Server, view *recordView) {
				srv.acmeDNS01.zones = nil
				srv.acmeDNS01.txtResolvers = []acmesrv.Resolver{view}
				srv.acmeDNS01.caaResolver = dns
				srv.acmeDNS01.propagationInterval = 100 * time.Millisecond
			}
			token := seedScopedToken(t, h.store, h.tenant, "issuers:read", "issuers:write", "secrets:read", "secrets:write", "egress:private")
			if status, body := secretsReq(t, h, http.MethodPost, "/api/v1/secrets/store", token, map[string]any{
				"name": "dns/death/bearer-token", "value": "death-webhook-token"}); status != http.StatusCreated {
				t.Fatalf("store the webhook token: %d %s", status, body)
			}
			if status, body := secretsReq(t, h, http.MethodPost, "/api/v1/acme/dns-01/provider-configs", token, map[string]any{
				"name": "death", "provider": "webhook", "zone": "death.test", "config": map[string]any{"endpoint": dns.URL()},
				"credential_refs":        map[string]any{"bearer_token_ref": "secret://dns/death/bearer-token"}, // #nosec G101 -- secret reference, no credential value (CWE-798)
				"allow_private_endpoint": true, "private_egress_cidrs": []string{serviceNowSinkCIDR(t, dns.URL())},
				"allowed_methods": []string{"dns-01"}, "allow_upstream_dv": true,
			}); status != http.StatusCreated {
				t.Fatalf("create the DNS provider: %d %s", status, body)
			}

			first := startDyingWorker(t, h, authorities)
			theirs := &recordView{records: dns}
			theirs.hidden.Store(waitingForDNS)
			seeAs(first.srv, theirs)
			seeAs(h.srv, &recordView{records: dns})
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, _ = first.srv.externalCAs.IssueExternalCA(ctx, h.tenant, "dying", "death-order", "death-order",
				externalOrderRequest(t, "app.death.test"))
			if waitingForDNS {
				waitFor(t, "the wait for the record", 40*time.Second, func() bool { return theirs.looks.Load() > 3 })
			} else {
				select {
				case <-finalizing:
				case <-time.After(time.Minute):
					t.Fatal("the certificate was never asked for")
				}
			}
			first.kill()
			startServedExternalCADispatcher(t, h)

			row := func() (status string, attempts, pending int) {
				if err := h.store.SystemPool().QueryRow(t.Context(), `SELECT status, attempts, cardinality(receiver_pending_ids) FROM outbox
					WHERE tenant_id = $1 AND destination = 'external-ca.issue'`, h.tenant).Scan(&status, &attempts, &pending); err != nil {
					t.Fatal(err)
				}
				return status, attempts, pending
			}
			if waitingForDNS {
				waitFor(t, "the certificate from the next worker", 90*time.Second, func() bool {
					status, _, _ := row()
					return status == "delivered"
				})
				if _, attempts, pending := row(); attempts != 1 || pending != 0 {
					t.Fatalf("the order was delivered with %d attempts counted and %d unresolved, want 1 and 0", attempts, pending)
				}
				if n := upstream.Finalizes(); n != 1 {
					t.Fatalf("the CA was asked for %d certificates, want 1", n)
				}
				if err := h.store.RequireTenantAgentWorkQuiescent(t.Context(), h.tenant); err != nil {
					t.Fatalf("something still waits for a person: %v", err)
				}
				return
			}
			waitFor(t, "the next worker's refusal", 90*time.Second, func() bool {
				status, attempts, _ := row()
				return status == "pending" && attempts >= 3
			})
			if n := upstream.Finalizes(); n != 1 {
				t.Fatalf("the CA was asked for %d certificates, want 1", n)
			}
			if err := h.store.RequireTenantAgentWorkQuiescent(t.Context(), h.tenant); !errors.Is(err, store.ErrTenantOutcomeUncertain) {
				t.Fatalf("an order that may have a certificate reads as %v, want an uncertain outcome", err)
			}
		})
	}
}

// A CA that refuses the finalize request made no certificate: the order waits
// as long as the CA asks and goes on by itself.
func TestServedExternalOrderRateLimitedAtFinalize(t *testing.T) {
	upstream, err := acmefake.NewServer()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(upstream.Close)
	upstream.OnFinalize(func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Content-Type", "application/problem+json")
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"type":"urn:ietf:params:acme:error:rateLimited","detail":"too many certificates"}`)
		return true
	})
	upstream.RequireDomainValidation("", false)
	account, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(account.Destroy)
	plugin, err := letsencrypt.NewPluginWithRemoteAccountSigner("limited", upstream.DirectoryURL(), &http.Client{Timeout: 10 * time.Second},
		account, letsencrypt.WithChallengeSolver(acceptingSolver{}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(plugin.Destroy)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.ExternalCAs = []ExternalCA{{ID: "limited", Type: "letsencrypt", TenantID: servedTestTenant, CA: plugin}}
	})
	startServedExternalCADispatcher(t, h)
	queueExternalOrder(t, h, "limited", "limited.served.test")
	waitFor(t, "the order to wait for the CA", 30*time.Second, func() bool {
		status, attempts, dueIn := externalOrderRow(t, h)
		return status == "pending" && attempts == 0 && dueIn > 3500
	})
	if err := h.store.RequireTenantAgentWorkQuiescent(t.Context(), h.tenant); err != nil {
		t.Fatalf("a refused request reads as unresolved: %v", err)
	}
	upstream.OnFinalize(nil)
	if _, err := h.store.SystemPool().Exec(t.Context(), `UPDATE outbox SET next_attempt_at = now()
		WHERE tenant_id = $1 AND destination = 'external-ca.issue'`, h.tenant); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the certificate", 30*time.Second, func() bool {
		status, _, _ := externalOrderRow(t, h)
		return status == "delivered"
	})
	if n := upstream.Finalizes(); n != 2 {
		t.Fatalf("%d finalize requests, want the refused one and one more", n)
	}
}

// acceptingSolver answers a challenge of the CA double with nothing to publish.
type acceptingSolver struct{}

func (acceptingSolver) SolvableChallenges() []string { return []string{acmekey.ChallengeDNS01} }

func (acceptingSolver) Solve(context.Context, acmekey.ChallengeRequest) (func(context.Context) error, error) {
	return nil, nil
}

func externalOrderRequest(t *testing.T, name string) api.ExternalCAIssueRequest {
	t.Helper()
	return api.ExternalCAIssueRequest{CSRDER: externalCACSR(t, name), DNSNames: []string{name}, KeyOrigin: "requester"}
}
