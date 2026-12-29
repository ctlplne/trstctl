// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/config"
	cryptoca "trstctl.com/trstctl/internal/crypto/ca"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/orchestrator"
)

// ownLifetimeCA signs for the lifetime it was set up with, whatever the request
// asks, as a CA with a fixed policy does.
type ownLifetimeCA struct {
	mu       sync.Mutex
	issuer   *cryptoca.Authority
	lifetime time.Duration
	orders   int
	revoked  []string
}

func (c *ownLifetimeCA) Name() string { return "own-lifetime" }

func (c *ownLifetimeCA) Issue(_ context.Context, req ca.IssueRequest) (ca.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.orders++
	now := time.Now().Truncate(time.Second)
	issued, err := c.issuer.IssueFromCSRBetween(req.CSR, now.Add(-time.Minute), now.Add(-time.Minute).Add(c.lifetime))
	if err != nil {
		return ca.Certificate{}, err
	}
	info, err := certinfo.Inspect(issued.CertificatePEM)
	if err != nil {
		return ca.Certificate{}, err
	}
	return ca.Certificate{CertificatePEM: issued.CertificatePEM, Serial: info.SerialNumber, NotAfter: info.NotAfter, Issuer: c.Name()}, nil
}

func (c *ownLifetimeCA) Revoke(_ context.Context, req ca.RevokeRequest) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.revoked = append(c.revoked, req.Serial)
	return nil
}

func (c *ownLifetimeCA) counts() (int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.orders, len(c.revoked)
}

// A certificate that breaks the rule is revoked at the CA, the identity says
// what arrived and what the rule wants, the attempt ends, and one request after
// the CA is corrected gets the certificate.
func TestServedRefusedExternalCertificateIsRevokedExplainedAndRetried(t *testing.T) {
	issuer, err := cryptoca.NewAuthority("Own Lifetime CA")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(issuer.Destroy)
	upstream := &ownLifetimeCA{issuer: issuer, lifetime: 24 * time.Hour}
	h := newServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.ExternalCAs = []ExternalCA{{ID: "own-lifetime", Type: "smallstep", TenantID: servedTestTenant, CA: upstream}}
	})
	registerServedTenant(t, h, "refused external certificate")
	token := seedScopedToken(t, h.store, h.tenant, "profiles:write", "owners:write", "identities:write", "identities:read", "connectors:write", "certs:issue", "certs:read", "issuers:read")
	create := func(path string, body any) string {
		t.Helper()
		code, out := secretsReq(t, h, http.MethodPost, path, token, body)
		if code != http.StatusCreated {
			t.Fatalf("create %s: %d %s", path, code, out)
		}
		var v struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(out, &v); err != nil {
			t.Fatal(err)
		}
		return v.ID
	}
	create("/api/v1/profiles", map[string]any{"name": "short", "spec": map[string]any{"max_validity": "30m", "allowed_protocols": []string{"api"}}})
	owner := create("/api/v1/owners", map[string]any{"kind": "workload", "name": "Short lived"})
	id := create("/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": "short.refused.example.test", "owner_id": owner,
		"attributes": map[string]any{"profile_name": "short", "issuing_authority_source": "external", "issuing_authority_id": "own-lifetime"}})
	code, out := secretsReq(t, h, http.MethodPost, "/api/v1/identities/"+id+"/transitions", token, map[string]any{"to": "issued", "reason": "first certificate"})
	if code != http.StatusOK && code != http.StatusAccepted {
		t.Fatalf("issue: %d %s", code, out)
	}
	read := func() (string, string, string) {
		t.Helper()
		code, out := secretsReq(t, h, http.MethodGet, "/api/v1/identities/"+id, token, nil)
		var v struct {
			Status string `json:"status"`
			Code   string `json:"issuance_failure_code"`
			Detail string `json:"issuance_failure_detail"`
		}
		if code != http.StatusOK || json.Unmarshal(out, &v) != nil {
			t.Fatalf("read identity: %d %s", code, out)
		}
		return v.Status, v.Code, v.Detail
	}
	drainServedOutbox(t, h)
	status, failure, detail := read()
	orders, revoked := upstream.counts()
	if status != "issuance_failed" || failure != "external_ca_profile_refused" {
		t.Fatalf("identity is %s / %s / %q after a refused certificate (orders %d)", status, failure, detail, orders)
	}
	for _, want := range []string{"valid for 24 hours", "30 minutes", `rule "short"`, "trstctl revoked that certificate"} {
		if !strings.Contains(detail, want) {
			t.Fatalf("the identity does not say %q: %s", want, detail)
		}
	}
	if orders != 1 || revoked != 1 {
		t.Fatalf("orders %d and revocations %d, want one of each", orders, revoked)
	}

	if code, out := secretsReq(t, h, http.MethodGet, "/api/v1/home/attention", token, nil); code != http.StatusOK ||
		!strings.Contains(string(out), `"refused_certificates"`) || !strings.Contains(string(out), "valid for 24 hours") {
		t.Fatalf("Home does not name the refused certificate: %d %s", code, out)
	}

	// Tried again before the CA is corrected: refused again. A rebuild of the
	// read models then applies the first grant again, and it is spent.
	if code, out := secretsReq(t, h, http.MethodPost, "/api/v1/identities/"+id+"/issuance-retry", token, map[string]any{"reason": "too early"}); code != http.StatusAccepted {
		t.Fatalf("first try again: %d %s", code, out)
	}
	drainServedOutbox(t, h)
	if orders, revoked := upstream.counts(); orders != 2 || revoked != 2 {
		t.Fatalf("after the second refusal: orders %d, revocations %d", orders, revoked)
	}
	if err := h.srv.proj.Rebuild(t.Context(), h.log); err != nil {
		t.Fatal(err)
	}
	var queued int
	if err := h.store.SystemPool().QueryRow(t.Context(), `SELECT count(*) FROM outbox
		WHERE tenant_id = $1 AND status = 'pending' AND destination IN ('ca.issue', 'endpoint.renew', 'external-ca.issue')`, h.tenant).Scan(&queued); err != nil {
		t.Fatal(err)
	}
	if queued != 0 {
		t.Fatalf("the rebuild queued %d spent commands again", queued)
	}

	upstream.mu.Lock()
	upstream.lifetime = 15 * time.Minute
	upstream.mu.Unlock()
	code, out = secretsReq(t, h, http.MethodPost, "/api/v1/identities/"+id+"/issuance-retry", token, map[string]any{"reason": "the CA was corrected"})
	if code != http.StatusAccepted {
		t.Fatalf("try again: %d %s", code, out)
	}
	drainServedOutbox(t, h)
	status, failure, detail = read()
	orders, revoked = upstream.counts()
	if status != "issued" && status != "deployed" || failure != "" || orders != 3 || revoked != 2 {
		t.Fatalf("after trying again: %s / %s / %q, orders %d, revocations %d", status, failure, detail, orders, revoked)
	}
}

// pickyCA refuses every name that starts with "bad-".
type pickyCA struct{ *ownLifetimeCA }

func (c pickyCA) Issue(ctx context.Context, req ca.IssueRequest) (ca.Certificate, error) {
	if strings.HasPrefix(req.DNSNames[0], "bad-") {
		return ca.Certificate{}, errors.New("the CA rejects this name")
	}
	return c.ownLifetimeCA.Issue(ctx, req)
}

// Twenty names that the CA keeps refusing do not hold back a healthy name at the
// same CA: its order goes through at once, without a restart.
func TestServedFailingNamesDoNotStopAHealthyRenewal(t *testing.T) {
	issuer, err := cryptoca.NewAuthority("Picky CA")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(issuer.Destroy)
	upstream := pickyCA{&ownLifetimeCA{issuer: issuer, lifetime: 15 * time.Minute}}
	h := newServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.ExternalCAs = []ExternalCA{{ID: "picky", Type: "smallstep", TenantID: servedTestTenant, CA: upstream}}
	})
	registerServedTenant(t, h, "failing names beside a healthy one")
	startServedDirectOutboxPump(t, h.srv)
	order := func(name, key string) error {
		_, err := h.srv.externalCAs.IssueExternalCA(t.Context(), h.tenant, "picky", key, "binding-"+key, api.ExternalCAIssueRequest{
			CSRDER: externalCACSR(t, name), DNSNames: []string{name}, TTLSeconds: 900,
		})
		return err
	}
	if err := order("healthy.example.test", "first"); err != nil {
		t.Fatal(err)
	}
	for i := range 20 {
		name := "bad-" + strconv.Itoa(i) + ".example.test"
		if err := order(name, name); err == nil {
			t.Fatalf("%s was issued", name)
		}
	}
	started := time.Now()
	if err := order("healthy.example.test", "renewal"); err != nil {
		t.Fatalf("the healthy renewal did not get through after 20 failing names: %v", err)
	}
	if waited := time.Since(started); waited > 20*time.Second {
		t.Fatalf("the healthy renewal waited %s behind failing names", waited)
	}
}

// waitingCA cannot fill an order until it is let through, as an ACME authority
// that waits for domain validation.
type waitingCA struct {
	*ownLifetimeCA
	ready *atomic.Bool
}

func (c waitingCA) Issue(ctx context.Context, req ca.IssueRequest) (ca.Certificate, error) {
	if !c.ready.Load() {
		return ca.Certificate{}, ca.Answered(fmt.Errorf("%w: waiting", ca.ErrIssuanceNotSubmitted), "The CA waits for a DNS record.")
	}
	return c.ownLifetimeCA.Issue(ctx, req)
}

// A waiting order says what it waits for, and the same request under a new key
// follows it: the CA signs once.
func TestServedWaitingOrderExplainsAndIsNotPlacedTwice(t *testing.T) {
	issuer, err := cryptoca.NewAuthority("Waiting CA")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(issuer.Destroy)
	ready := &atomic.Bool{}
	upstream := waitingCA{&ownLifetimeCA{issuer: issuer, lifetime: time.Hour}, ready}
	h := newServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.ExternalCAs = []ExternalCA{{ID: "waiting", Type: "smallstep", TenantID: servedTestTenant, CA: upstream}}
	})
	registerServedTenant(t, h, "waiting order")
	startServedDirectOutboxPump(t, h.srv)
	csr := externalCACSR(t, "waiting.example.test")
	order := func(key string) error {
		_, err := h.srv.externalCAs.IssueExternalCA(t.Context(), h.tenant, "waiting", key, "the-same-request", api.ExternalCAIssueRequest{
			CSRDER: csr, DNSNames: []string{"waiting.example.test"}, TTLSeconds: 3600,
		})
		return err
	}
	for _, key := range []string{"first", "second"} {
		if err := order(key); err == nil || !strings.Contains(err.Error(), "waits for a DNS record") {
			t.Fatalf("%s call: %v", key, err)
		}
	}
	ready.Store(true)
	drainServedOutbox(t, h)
	if err := order("third"); err != nil {
		// The open order completed; a later identical request is a new one.
		t.Fatal(err)
	}
	if orders, _ := upstream.counts(); orders > 2 {
		t.Fatalf("the CA signed %d certificates for one repeated request", orders)
	}
}

// The note of a refused certificate and the command that revokes it are one
// transaction, and a delivery that runs again restores a command that is
// missing while the revocation is only requested.
func TestServedRefusedCertificateRevocationSurvivesARedelivery(t *testing.T) {
	issuer, err := cryptoca.NewAuthority("Own Lifetime CA")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(issuer.Destroy)
	h := newServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.ExternalCAs = []ExternalCA{{ID: "own-lifetime", Type: "smallstep", TenantID: servedTestTenant,
			CA: &ownLifetimeCA{issuer: issuer, lifetime: time.Hour}}}
	})
	registerServedTenant(t, h, "refused certificate redelivery")
	deliver := h.srv.externalCAs.noteRefused("own-lifetime", true)
	request := ca.IssueRequest{TenantID: h.tenant}
	certificate := ca.Certificate{Serial: "0a1b2c", CertificatePEM: []byte("public")}
	commands := func() int {
		t.Helper()
		var n int
		if err := h.store.SystemPool().QueryRow(t.Context(), `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND destination = $2`,
			h.tenant, orchestrator.DestinationExternalCARevokeRefused).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for range 2 {
		if err := deliver(t.Context(), "operation:external-ca:own-lifetime", request, certificate, "The CA sent too much."); err != nil {
			t.Fatal(err)
		}
		if commands() != 1 {
			t.Fatalf("%d revocation commands, want 1", commands())
		}
		if _, err := h.store.SystemPool().Exec(t.Context(), `DELETE FROM outbox WHERE tenant_id = $1 AND destination = $2`,
			h.tenant, orchestrator.DestinationExternalCARevokeRefused); err != nil {
			t.Fatal(err)
		}
	}
}
