// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"errors"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// Both reports can pass an HTTP ownership lookup while no evidence exists.
// Race at the admitted command, then check that a writer's report does not
// take the winning reader's label. Replay must make the same decision.
func TestServedSecretDeliveryFirstReporterOwnsLabel(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil))
	writer := seedScopedTokenSubject(t, h.store, h.tenant, "delivery-writer", "secrets:read", "secrets:write")
	subjects := []string{"orders-a", "orders-b"}
	readers := []string{
		seedScopedTokenSubject(t, h.store, h.tenant, subjects[0], "secrets:read"),
		seedScopedTokenSubject(t, h.store, h.tenant, subjects[1], "secrets:read"),
	}
	const name = "delivery-proof"
	const second = "another-proof"
	for _, n := range []string{name, second} {
		status, _ := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/store", writer, "setup-"+n, map[string]any{"name": n, "value": "local-test-placeholder"})
		if status != http.StatusCreated {
			t.Fatalf("setup failed with %d", status)
		}
	}
	request := func(n string) projections.SecretDeliveryItem {
		return projections.SecretDeliveryItem{Name: n, Version: 1}
	}
	ctx := t.Context()
	start := make(chan struct{})
	var results [2]chan error
	for i, subject := range subjects {
		ch := make(chan error, 1)
		results[i] = ch
		go func() {
			<-start
			ch <- h.srv.orch.ReportSecretDelivery(ctx, h.tenant, projections.SecretDeliveryReported{Consumer: "orders", State: "injected", ReportedBy: subject, Items: []projections.SecretDeliveryItem{request(name)}}, false)
		}()
	}
	close(start)
	a, b := <-results[0], <-results[1]
	winner := 0
	switch {
	case a == nil && errors.Is(b, store.ErrSecretDeliveryClaim):
	case b == nil && errors.Is(a, store.ErrSecretDeliveryClaim):
		winner = 1
	default:
		t.Fatalf("expected exactly one accepted first report, got %v and %v", a, b)
	}
	report := func(token, key string, want int, items ...projections.SecretDeliveryItem) {
		t.Helper()
		status, _ := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/deliveries", token, key, map[string]any{"consumer": "orders", "state": "verified", "secrets": items})
		if status != want {
			t.Fatalf("%s returned %d, want %d", key, status, want)
		}
	}
	report(readers[1-winner], "claim-mixed", http.StatusForbidden, request(second), request(name))
	if rows, err := h.store.ListSecretDeliveries(ctx, h.tenant, second); err != nil || len(rows) != 0 {
		t.Fatal("a refused batch recorded a partial result")
	}
	report(writer, "claim-writer", http.StatusOK, request(name))
	check := func() {
		t.Helper()
		rows, err := h.store.ListSecretDeliveries(ctx, h.tenant, name)
		if err != nil || len(rows) != 1 || rows[0].ReportedBy != subjects[winner] || rows[0].VerifiedVersion != 1 {
			t.Fatal("writer report did not preserve the first reporter and the verified version")
		}
	}
	check()
	projector := projections.New(h.store)
	if err := projector.ProjectCatchUp(ctx, h.srv.log); err != nil {
		t.Fatal(err)
	}
	if err := projector.Rebuild(ctx, h.srv.log); err != nil {
		t.Fatal(err)
	}
	check()
	report(readers[1-winner], "claim-loser", http.StatusForbidden, request(name))
	report(readers[winner], "claim-owner", http.StatusOK, request(name))
}
