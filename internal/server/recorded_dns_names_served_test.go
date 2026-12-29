// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"trstctl.com/trstctl/internal/tenantnames"
)

// sharedNames is a source of recorded names that every replica of a test reads, as they read
// one database.
type sharedNames struct {
	mu              sync.Mutex
	held, withdrawn map[string][]string
	broken          error
}

func (s *sharedNames) DNSNames(_ context.Context, tenantID string) ([]string, []string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.held[tenantID]), slices.Clone(s.withdrawn[tenantID]), s.broken
}

func (s *sharedNames) AnyDNSName(context.Context) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.held)+len(s.withdrawn) != 0, s.broken
}

func (s *sharedNames) Requests(context.Context, string) ([]tenantnames.Request, bool, error) {
	return nil, false, nil
}

func (s *sharedNames) Ask(context.Context, string, string, string, string) error {
	return tenantnames.ErrNothingToAsk
}

func (s *sharedNames) set(change func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change()
}

// A name from the injected source decides issuance and its preview like a name of the settings
// file, on every replica and without a restart. A name taken away stops further issuance with a
// sentence that says why, and a source that cannot be read issues nothing.
func TestServedRecordedDNSNamesDecideIssuanceWithoutARestart(t *testing.T) {
	names := &sharedNames{held: map[string][]string{}, withdrawn: map[string][]string{}}
	r := newBuiltInCARequests(t, func(d *Deps) { d.RecordedNames = names })
	registerServedTenantID(t, r.h, secondTenantID, "Second")
	ctx := t.Context()
	replica, err := Build(ctx, Deps{Store: r.h.store, Log: r.h.log, Signer: r.h.signer, SignAuthorizer: r.h.authz, CACertFile: r.h.caFile, KEK: r.h.kek, RecordedNames: names})
	if err != nil {
		t.Fatal(err)
	}
	cleanupServedServer(t, replica)
	ts := httptest.NewServer(replica.Handler())
	t.Cleanup(ts.Close)
	second := &servedHarness{srv: replica, ts: ts, store: r.h.store, log: r.h.log, tenant: r.h.tenant}
	preview := func(h *servedHarness, id string) string {
		t.Helper()
		_, plan := secretsReq(t, h, http.MethodPost, "/api/v1/identities/"+id+"/transitions/preview", r.token, map[string]any{"to": "issued"})
		return string(plan)
	}

	first, later := r.identity("www.shop.example.test"), r.identity("api.shop.example.test")
	if status, body := r.issue(first, ""); status != http.StatusConflict {
		t.Fatalf("issue without names: %d %s", status, body)
	}
	names.set(func() { names.held[r.h.tenant] = []string{"shop.example.test"} })
	if plan := preview(second, first); !strings.Contains(plan, `"ready":true`) {
		t.Fatalf("the other replica does not follow: %s", plan)
	}
	if status, body := r.issue(first, ""); status != http.StatusOK {
		t.Fatalf("issue a permitted name: %d %s", status, body)
	}
	r.sign()

	names.set(func() {
		names.withdrawn[r.h.tenant], names.held[r.h.tenant] = names.held[r.h.tenant], nil
	})
	if status, body := r.issue(later, ""); status != http.StatusConflict || !strings.Contains(body, "was taken away") {
		t.Fatalf("issue after the withdrawal: %d %s", status, body)
	}
	names.set(func() {
		names.held[r.h.tenant], names.broken = []string{"shop.example.test"}, errors.New("database gone")
	})
	if status, body := r.issue(later, ""); status == http.StatusOK {
		t.Fatalf("issued while the names could not be read: %s", body)
	}
	if plan := preview(second, later); strings.Contains(plan, `"ready":true`) {
		t.Fatalf("previewed as ready while the names could not be read: %s", plan)
	}
}
