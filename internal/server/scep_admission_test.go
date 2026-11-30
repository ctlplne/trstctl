// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

func TestSCEPSourceAdmissionSharesBudgetsAcrossRequests(t *testing.T) {
	st := newServerTestStore(t)
	tenantID := uuid.NewString()
	t.Cleanup(func() {
		if err := st.WithTenant(context.Background(), tenantID, func(tx pgx.Tx) error {
			_, err := tx.Exec(context.Background(),
				`DELETE FROM rate_limits WHERE tenant_id = $1 AND bucket LIKE 'scep:pki-%'`, tenantID)
			return err
		}); err != nil {
			t.Errorf("remove SCEP admission buckets: %v", err)
		}
	})
	called := 0
	sp := &servedProtocols{scepRateStore: st, scepTenant: tenantID}
	secondStore, err := store.Open(t.Context(), serverTestPostgresDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(secondStore.Close)
	second := &servedProtocols{scepRateStore: secondStore, scepTenant: tenantID}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called++
		w.WriteHeader(http.StatusNoContent)
	})
	h := sp.scepSourceAdmissionWithLimits(next, 2, 4)
	hSecond := second.scepSourceAdmissionWithLimits(next, 2, 4)
	request := func(handler http.Handler, source, operation string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/scep?operation="+operation, nil)
		r.RemoteAddr = source + ":1234"
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, r)
		return response
	}
	for _, handler := range []http.Handler{h, hSecond} {
		if response := request(handler, "192.0.2.10", "PKIOperation"); response.Code != http.StatusNoContent {
			t.Fatalf("admitted source status = %d", response.Code)
		}
	}
	if response := request(h, "192.0.2.10", "PKIOperation"); response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" {
		t.Fatalf("source limit status = %d, retry-after = %q", response.Code, response.Header().Get("Retry-After"))
	}
	if response := request(hSecond, "192.0.2.11", "PKIOperation"); response.Code != http.StatusNoContent {
		t.Fatalf("second source status = %d", response.Code)
	}
	if response := request(h, "192.0.2.12", "PKIOperation"); response.Code != http.StatusTooManyRequests {
		t.Fatalf("tenant limit status = %d", response.Code)
	}
	if response := request(h, "192.0.2.12", "GetCACert"); response.Code != http.StatusNoContent {
		t.Fatalf("read-only CA retrieval status = %d", response.Code)
	}
	if called != 4 {
		t.Fatalf("admitted handler calls = %d, want 4", called)
	}
}

func TestServedSCEPRateLimitRefusesBeforeParsing(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{
		SCEP: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
	})
	send := func() (*http.Response, error) {
		return h.ts.Client().Post(h.ts.URL+"/scep?operation=PKIOperation",
			"application/x-pki-message", bytes.NewReader([]byte("invalid request")))
	}
	first, err := send()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, first.Body)
	_ = first.Body.Close()
	if first.StatusCode != http.StatusBadRequest {
		t.Fatalf("initial request status = %d, want 400", first.StatusCode)
	}
	var sourceBucket string
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(),
			`SELECT bucket FROM rate_limits WHERE tenant_id = $1 AND bucket LIKE 'scep:pki-source:%'`, h.tenant).Scan(&sourceBucket)
	}); err != nil {
		t.Fatalf("read served source budget: %v", err)
	}
	t.Cleanup(func() {
		if _, err := h.store.SystemPool().Exec(context.Background(),
			`DELETE FROM rate_limits WHERE tenant_id = $1 AND bucket IN ('scep:pki-tenant', $2)`, h.tenant, sourceBucket); err != nil {
			t.Errorf("remove served SCEP budgets: %v", err)
		}
	})
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(),
			`UPDATE rate_limits SET tokens = 0, updated_at = now() + interval '1 minute'
			 WHERE tenant_id = $1 AND bucket = $2`, h.tenant, sourceBucket)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	before, err := h.log.LastSequence(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	limited, err := send()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, limited.Body)
	_ = limited.Body.Close()
	if limited.StatusCode != http.StatusTooManyRequests || limited.Header.Get("Retry-After") == "" {
		t.Fatalf("served limit status = %d, retry-after = %q", limited.StatusCode, limited.Header.Get("Retry-After"))
	}
	if after, err := h.log.LastSequence(t.Context()); err != nil || after != before {
		t.Fatalf("rate-limited source head = %d, want %d, err=%v", after, before, err)
	}
}
