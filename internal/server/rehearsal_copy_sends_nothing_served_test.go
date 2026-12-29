// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// originalInstallationCA is the certificate authority of the original
// installation. It counts orders.
type originalInstallationCA struct {
	mu     sync.Mutex
	orders int
}

func (c *originalInstallationCA) Name() string { return "real CA" }

func (c *originalInstallationCA) Issue(context.Context, ca.IssueRequest) (ca.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.orders++
	return ca.Certificate{}, errors.New("counted")
}

func (c *originalInstallationCA) asked() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.orders
}

func TestServedRehearsalCopySendsNothingAtItsStop(t *testing.T) {
	original := &originalInstallationCA{}
	settings := func(d *Deps) {
		d.ExternalCAs = []ExternalCA{{ID: "real", Type: "test", TenantID: servedTestTenant, CA: original}}
		d.Bulkhead = bulkhead.NewSet(config.Default().Bulkheads.Configs()...)
	}
	h := newOperatingServedHarness(t, config.Protocols{}, settings)
	// The backup was made while one row waited in every family of the outbox.
	queueExternalOrder(t, h, "real", "www.copy.test")
	destinations := []string{
		"pam.discovery.run", "discovery.run", "cloud.machine.stop", "external-ca.revoke", "connector.deploy",
		"dynsecret.revoke", "secret.sync", "managedkey.rotate", "transparency.submit", "codesign.sign",
		"notification.send", store.TenantKeyDomainSealDestination, "incident.fleet_reissuance.run",
		"cmdb.certificate_export", "audit.feed.deliver", "webhook.post",
	}
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		for _, destination := range destinations {
			if _, err := h.srv.outbox.EnqueueIfAbsent(t.Context(), tx, orchestrator.Entry{TenantID: h.tenant,
				Destination: destination, IdempotencyKey: "copy-" + destination, Payload: []byte(`{}`)}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	untouched := func(when string) {
		t.Helper()
		var rows, touched int
		if err := h.store.SystemPool().QueryRow(t.Context(), `SELECT count(*), count(*) FILTER (WHERE status <> 'pending' OR attempts <> 0)
			FROM outbox WHERE tenant_id = $1 AND (idempotency_key LIKE 'copy-%' OR destination = 'external-ca.issue')`,
			h.tenant).Scan(&rows, &touched); err != nil {
			t.Fatal(err)
		}
		if rows != len(destinations)+1 || touched != 0 || original.asked() != 0 {
			t.Fatalf("%s: %d of %d waiting rows were worked on and the real CA was asked %d times", when, touched, rows, original.asked())
		}
	}
	untouched("setup")

	// The copy, with the settings of the original and TRSTCTL_REHEARSAL_COPY=true.
	deps := Deps{Store: h.store, Log: h.log, Signer: h.signer, SignAuthorizer: h.authz, CACertFile: h.caFile, KEK: h.kek, RehearsalCopy: true}
	settings(&deps)
	copied, err := Build(context.Background(), deps)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Second) // somebody looks at it
	untouched("while the copy was looked at")

	// No caller of the dispatcher sends, not only its stop.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := copied.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	untouched("after a sweep")
	// Ctrl-C, or "docker compose down": the last step of serveRuntime.
	if err := copied.shutdownForRun(ctx); err != nil {
		t.Fatal(err)
	}
	untouched("after the stop")
}

// A page of a copy must not reach a system of the original installation.
func TestRehearsalCopyAsksNoOutsideSystem(t *testing.T) {
	netsec.SetProcessEgressPolicy(rehearsalEgress{})
	defer netsec.SetProcessEgressPolicy(nil)
	_, err := netsec.SafeClient(time.Second).Get("https://ocsp.ca.example/")
	if !errors.Is(err, errRehearsalCopyEgress) {
		t.Fatalf("a rehearsal copy asked an outside system: %v", err)
	}
	if err := netsec.SafeDialControl("tcp", "203.0.113.7:443", nil); !errors.Is(err, errRehearsalCopyEgress) {
		t.Fatalf("a rehearsal copy dialed an address: %v", err)
	}
}
