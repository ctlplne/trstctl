// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
)

// A client that retries after a timeout or a failover sends the same request with the same
// Idempotency-Key while the first may still run, to this replica or to another. Every one of
// them gets the one answer of the one command.
func TestServedOverlappingRequestsWithOneKeyGetOneAnswer(t *testing.T) {
	for _, replicas := range []int{1, 2} {
		t.Run(fmt.Sprintf("replicas=%d", replicas), func(t *testing.T) { overlappingRequests(t, replicas) })
	}
}

func overlappingRequests(t *testing.T, replicas int) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	servers := []*httptest.Server{h.ts}
	for len(servers) < replicas {
		srv, err := Build(ctx, Deps{Store: h.store, Log: h.log, Signer: h.signer, SignAuthorizer: h.authz,
			CACertFile: h.caFile, KEK: h.kek})
		if err != nil {
			t.Fatalf("build the second replica: %v", err)
		}
		cleanupServedServer(t, srv)
		ts := httptest.NewServer(srv.Handler())
		t.Cleanup(ts.Close)
		servers = append(servers, ts)
	}
	token := seedScopedToken(t, h.store, h.tenant, "owners:write", "identities:read", "identities:write", "certs:read", "certs:issue",
		"certs:revoke", "certs:write", "issuers:write", "issuers:read")
	owner := servedCreateID(t, h, token, "overlap-owner", "/api/v1/owners", map[string]any{"kind": "service", "name": "overlap-owner"})
	identity := func(name string) string {
		return servedCreateID(t, h, token, "identity-"+name, "/api/v1/identities", map[string]any{
			"kind": "x509_certificate", "name": name + ".example.test", "owner_id": owner,
		})
	}
	post := func(server int, path, key string, body any) (int, []byte) {
		return doBearer(t, servers[server%len(servers)], http.MethodPost, path, token, key, body)
	}
	lockRow := func(table, id string) func(pgx.Tx) error {
		return func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, "SELECT 1 FROM "+table+" WHERE tenant_id = $1 AND id = $2 FOR UPDATE", h.tenant, id)
			return err
		}
	}
	// overlap holds the command back so that all three requests are in flight at once.
	overlap := func(name, path string, body any, want int, hold func(pgx.Tx) error) {
		t.Helper()
		type answer struct {
			status int
			body   string
		}
		var answers [3]answer
		var wg sync.WaitGroup
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			if err := hold(tx); err != nil {
				return err
			}
			for n, delay := range []time.Duration{0, 50 * time.Millisecond, 500 * time.Millisecond} {
				wg.Add(1)
				go func() {
					defer wg.Done()
					time.Sleep(delay)
					status, raw := post(n, path, "overlap-"+name, body)
					answers[n] = answer{status, string(raw)}
				}()
			}
			time.Sleep(1500 * time.Millisecond)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		wg.Wait()
		for n, got := range answers {
			if got.status != want || got.body != answers[0].body {
				t.Errorf("%s: request %d = %d %s; request 0 = %d %s", name, n, got.status, got.body, answers[0].status, answers[0].body)
			}
		}
		if err := h.srv.Drain(ctx); err != nil {
			t.Fatal(err)
		}
	}
	transitions := func(id string) int {
		t.Helper()
		history, err := h.store.IdentityTransitions(ctx, h.tenant, id)
		if err != nil {
			t.Fatal(err)
		}
		return len(history)
	}

	leaf := identity("overlap")
	path := "/api/v1/identities/" + leaf + "/transitions"
	// repeatAfterLostAnswer is the same command after its replica died between the change
	// and the record of its answer: it changes nothing again and reads as done.
	repeatAfterLostAnswer := func(name, to string) {
		t.Helper()
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE idempotency_keys SET status = 'bound', result = NULL, completed_at = NULL,
				lease_holder = gen_random_uuid(), lease_expires_at = clock_timestamp() - interval '1 second'
				WHERE tenant_id = $1 AND key = $2`, h.tenant, "overlap-"+name)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		before := transitions(leaf)
		if status, body := post(1, path, "overlap-"+name, map[string]any{"to": to}); status != http.StatusOK {
			t.Errorf("%s repeated after a lost answer = %d %s", name, status, body)
		}
		if after := transitions(leaf); after != before {
			t.Errorf("%s repeated after a lost answer made %d more transitions", name, after-before)
		}
	}
	overlap("issue", path, map[string]any{"to": "issued"}, http.StatusOK, lockRow("identities", leaf))
	repeatAfterLostAnswer("issue", "issued")
	if status, body := post(0, path, "deploy-overlap", map[string]any{"to": "deployed"}); status != http.StatusOK {
		t.Fatalf("deploy = %d %s", status, body)
	}
	if err := h.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	overlap("renew", path, map[string]any{"to": "renewing"}, http.StatusOK, lockRow("identities", leaf))
	repeatAfterLostAnswer("renew", "renewing")
	overlap("revoke", path, map[string]any{"to": "revoked", "reason": "cessationOfOperation"}, http.StatusOK, lockRow("identities", leaf))

	bulk := identity("overlap-bulk")
	if status, body := post(0, "/api/v1/identities/"+bulk+"/transitions", "issue-bulk", map[string]any{"to": "issued"}); status != http.StatusOK {
		t.Fatalf("issue = %d %s", status, body)
	}
	if err := h.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	overlap("bulk-revoke", "/api/v1/identities/bulk-revoke", map[string]any{"ids": []string{bulk}, "reason": "cessationOfOperation"},
		http.StatusOK, lockRow("identities", bulk))

	custodians := []string{
		seedServedAPIToken(t, ctx, h.store, h.tenant, "overlap-custodian-one", []string{"issuers:write", "issuers:read", "certs:issue"}),
		seedServedAPIToken(t, ctx, h.store, h.tenant, "overlap-custodian-two", []string{"issuers:write", "issuers:read", "certs:issue"}),
	}
	spec := map[string]any{"common_name": "overlap root", "max_path_len": 0, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"example.test"}, "extended_key_usages": []string{"serverAuth"}, "signature_algorithm": "ecdsa-p256"}
	ceremony := createCACeremony(t, h, token, "create_root", "", spec, 2, "overlap-root-ceremony")
	approveCACeremony(t, h, custodians[0], ceremony.ID, 1, "overlap-root-first")
	approveCACeremony(t, h, custodians[1], ceremony.ID, 2, "overlap-root-second")
	root := createRootCA(t, h, token, ceremony.ID, spec, "overlap-root-create")
	csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: hierarchyLeafCSR(t, "overlap-ca.example.test")}))
	overlap("ca-issue", "/api/v1/ca/authorities/"+root.ID+"/issue", map[string]any{"csr_pem": csr, "ttl_seconds": 3600},
		http.StatusCreated, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `LOCK TABLE ca_issued_certs IN EXCLUSIVE MODE`)
			return err
		})
}
