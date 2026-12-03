// SPDX-License-Identifier: BUSL-1.1

package acme

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	xacme "golang.org/x/crypto/acme"

	"trstctl.com/trstctl/internal/crypto/acmekey"
	"trstctl.com/trstctl/internal/crypto/jose"
)

func TestACMENonceQuotaRotatesOldest(t *testing.T) {
	nonceSrv := New(nil, AcceptAll{}).WithQuota(QuotaConfig{
		MaxNonces:                  1,
		MaxPendingOrders:           1,
		MaxPendingAuthorizations:   1,
		MaxPendingChallenges:       3,
		MaxPendingOrdersPerAccount: 1,
		MaxNewOrdersPerSource:      10,
		MaxNewAccountsPerSource:    10,
		MaxNewNoncesPerSource:      10,
		SourceWindow:               time.Minute,
		StateTTL:                   time.Hour,
	})

	rec := httptest.NewRecorder()
	nonceSrv.newNonce(rec, httptest.NewRequest(http.MethodGet, "http://ca.test/acme/new-nonce", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("first nonce status = %d, want 204", rec.Code)
	}
	first := rec.Header().Get("Replay-Nonce")
	rec = httptest.NewRecorder()
	nonceSrv.newNonce(rec, httptest.NewRequest(http.MethodGet, "http://ca.test/acme/new-nonce", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("next nonce status = %d, want 204", rec.Code)
	}
	if got := len(nonceSrv.nonces); got != 1 {
		t.Fatalf("nonce pool retained %d nonces, want quota-bound 1", got)
	}
	if _, ok := nonceSrv.nonces[first]; ok {
		t.Fatal("oldest nonce remained after pool rotation")
	}
}

func TestACMESignedResponseMintsNonceAtPoolLimit(t *testing.T) {
	srv := New(nil, AcceptAll{}).WithQuota(QuotaConfig{MaxNonces: 1})
	httpServer := httptest.NewServer(srv)
	t.Cleanup(httpServer.Close)

	client, err := acmekey.NewRSAClient(httpServer.URL + "/directory")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Register(context.Background(), &xacme.Account{}, xacme.AcceptTOS); err != nil {
		t.Fatalf("signed account response at nonce limit: %v", err)
	}
}

func TestACMEAccountCapacityReusesDeactivatedSlot(t *testing.T) {
	srv := New(nil, AcceptAll{}).WithQuota(QuotaConfig{MaxAccounts: 1})
	httpServer := httptest.NewServer(srv)
	t.Cleanup(httpServer.Close)
	register := func() error {
		client, err := acmekey.NewRSAClient(httpServer.URL + "/directory")
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err = client.Register(ctx, &xacme.Account{}, xacme.AcceptTOS)
		return err
	}
	if err := register(); err != nil {
		t.Fatalf("first registration: %v", err)
	}
	accounts, err := srv.AccountsContext(context.Background())
	if err != nil || len(accounts) != 1 {
		t.Fatalf("account inventory = %v, %v", accounts, err)
	}
	if _, err := srv.DeactivateAccountContext(context.Background(), accounts[0].ID); err != nil {
		t.Fatalf("deactivate account: %v", err)
	}
	if err := register(); err != nil {
		t.Fatalf("registration after deactivation: %v", err)
	}
}

func TestACMEQuotaRejectsPendingOrderOverflow(t *testing.T) {
	orderSrv := New(nil, AcceptAll{}).WithQuota(QuotaConfig{
		MaxNonces:                  10,
		MaxPendingOrders:           1,
		MaxPendingAuthorizations:   1,
		MaxPendingChallenges:       3,
		MaxPendingOrdersPerAccount: 1,
		MaxNewOrdersPerSource:      10,
		MaxNewAccountsPerSource:    10,
		MaxNewNoncesPerSource:      10,
		SourceWindow:               time.Minute,
		StateTTL:                   time.Hour,
	})
	acct := &account{url: "http://ca.test/acme/acct/1", status: statusValid}
	msg := &jose.ACMEMessage{Payload: []byte(`{"identifiers":[{"type":"dns","value":"one.quota.test"}]}`)}
	rec := httptest.NewRecorder()
	orderSrv.newOrder(rec, httptest.NewRequest(http.MethodPost, "http://ca.test/acme/new-order", nil), msg, acct)
	if rec.Code != http.StatusCreated {
		t.Fatalf("first order status = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	msg = &jose.ACMEMessage{Payload: []byte(`{"identifiers":[{"type":"dns","value":"two.quota.test"}]}`)}
	rec = httptest.NewRecorder()
	orderSrv.newOrder(rec, httptest.NewRequest(http.MethodPost, "http://ca.test/acme/new-order", nil), msg, acct)
	assertRateLimited(t, rec)
	if got := len(orderSrv.orders); got != 1 {
		t.Fatalf("order flood retained %d orders, want quota-bound 1", got)
	}
	if got := len(orderSrv.authzs); got != 1 {
		t.Fatalf("order flood retained %d authzs, want quota-bound 1", got)
	}
	if got := len(orderSrv.challenges); got != 3 {
		t.Fatalf("order flood retained %d challenges, want quota-bound 3", got)
	}
}

func TestACMEQuotaJanitorExpiresPendingState(t *testing.T) {
	srv := New(nil, AcceptAll{}).WithQuota(QuotaConfig{
		MaxNonces:                  10,
		MaxPendingOrders:           1,
		MaxPendingAuthorizations:   1,
		MaxPendingChallenges:       3,
		MaxPendingOrdersPerAccount: 1,
		MaxNewOrdersPerSource:      10,
		MaxNewAccountsPerSource:    10,
		MaxNewNoncesPerSource:      10,
		SourceWindow:               time.Minute,
		NonceTTL:                   time.Minute,
		StateTTL:                   time.Nanosecond,
	})
	acct := &account{url: "http://ca.test/acme/acct/1", status: statusValid}
	msg := &jose.ACMEMessage{Payload: []byte(`{"identifiers":[{"type":"dns","value":"old.quota.test"}]}`)}
	rec := httptest.NewRecorder()
	srv.newOrder(rec, httptest.NewRequest(http.MethodPost, "http://ca.test/acme/new-order", nil), msg, acct)
	if rec.Code != http.StatusCreated {
		t.Fatalf("first order status = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	time.Sleep(5 * time.Millisecond)

	msg = &jose.ACMEMessage{Payload: []byte(`{"identifiers":[{"type":"dns","value":"fresh.quota.test"}]}`)}
	rec = httptest.NewRecorder()
	srv.newOrder(rec, httptest.NewRequest(http.MethodPost, "http://ca.test/acme/new-order", nil), msg, acct)
	if rec.Code != http.StatusCreated {
		t.Fatalf("second order after janitor expiry status = %d, want 201: %s", rec.Code, rec.Body.String())
	}
}

func TestACMEAccountOrderRateLimitIsAccountKeyed(t *testing.T) {
	srv := New(nil, AcceptAll{}).WithQuota(QuotaConfig{
		MaxNonces:                  10,
		MaxAccounts:                10,
		MaxPendingOrders:           10,
		MaxPendingAuthorizations:   10,
		MaxPendingChallenges:       30,
		MaxPendingOrdersPerAccount: 10,
		MaxNewOrdersPerAccount:     1,
		MaxNewOrdersPerSource:      10,
		MaxNewAccountsPerSource:    10,
		MaxNewNoncesPerSource:      10,
		SourceWindow:               time.Minute,
		StateTTL:                   time.Hour,
	})
	acctA := &account{url: "http://ca.test/acme/acct/a", status: statusValid}
	acctB := &account{url: "http://ca.test/acme/acct/b", status: statusValid}

	rec := createQuotaOrder(t, srv, acctA, "first.account-limit.test")
	if rec.Code != http.StatusCreated {
		t.Fatalf("first account A order status = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	rec = createQuotaOrder(t, srv, acctA, "second.account-limit.test")
	assertRateLimited(t, rec)
	rec = createQuotaOrder(t, srv, acctB, "other-account.account-limit.test")
	if rec.Code != http.StatusCreated {
		t.Fatalf("account B order status = %d, want unaffected 201: %s", rec.Code, rec.Body.String())
	}
}

func TestACMEConcurrentOrderCapIsAccountKeyed(t *testing.T) {
	srv := New(nil, AcceptAll{}).WithQuota(QuotaConfig{
		MaxNonces:                  10,
		MaxAccounts:                10,
		MaxPendingOrders:           10,
		MaxPendingAuthorizations:   10,
		MaxPendingChallenges:       30,
		MaxPendingOrdersPerAccount: 1,
		MaxNewOrdersPerAccount:     10,
		MaxNewOrdersPerSource:      10,
		MaxNewAccountsPerSource:    10,
		MaxNewNoncesPerSource:      10,
		SourceWindow:               time.Minute,
		StateTTL:                   time.Hour,
	})
	acctA := &account{url: "http://ca.test/acme/acct/a", status: statusValid}
	acctB := &account{url: "http://ca.test/acme/acct/b", status: statusValid}

	rec := createQuotaOrder(t, srv, acctA, "first.concurrent-limit.test")
	if rec.Code != http.StatusCreated {
		t.Fatalf("first account A order status = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	rec = createQuotaOrder(t, srv, acctA, "second.concurrent-limit.test")
	assertRateLimited(t, rec)
	rec = createQuotaOrder(t, srv, acctB, "other-account.concurrent-limit.test")
	if rec.Code != http.StatusCreated {
		t.Fatalf("account B order status = %d, want unaffected 201: %s", rec.Code, rec.Body.String())
	}
}

func createQuotaOrder(t *testing.T, srv *Server, acct *account, domain string) *httptest.ResponseRecorder {
	t.Helper()
	msg := &jose.ACMEMessage{Payload: []byte(`{"identifiers":[{"type":"dns","value":"` + domain + `"}]}`)}
	rec := httptest.NewRecorder()
	srv.newOrder(rec, httptest.NewRequest(http.MethodPost, "http://ca.test/acme/new-order", nil), msg, acct)
	return rec
}

func assertRateLimited(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("quota status = %d, want 429: %s", rec.Code, rec.Body.String())
	}
	if retry := rec.Header().Get("Retry-After"); retry == "" {
		t.Fatal("quota response did not set Retry-After")
	}
	var problem struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
		t.Fatalf("decode problem response: %v", err)
	}
	if !strings.Contains(problem.Type, "rateLimited") {
		t.Fatalf("problem type = %q, want rateLimited", problem.Type)
	}
}

// C0145: registrations alone cannot fill and hold a mount's account cap.
func TestACMEAccountCapacityReclaimsAccountsThatNeverOrdered(t *testing.T) {
	srv := New(nil, AcceptAll{}).WithQuota(QuotaConfig{MaxAccounts: 2, IdleAccountTTL: time.Hour})
	httpServer := httptest.NewServer(srv)
	t.Cleanup(httpServer.Close)
	register := func() error {
		client, err := acmekey.NewRSAClient(httpServer.URL + "/directory")
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err = client.Register(ctx, &xacme.Account{}, xacme.AcceptTOS)
		return err
	}
	for i := range 2 {
		if err := register(); err != nil {
			t.Fatalf("registration %d: %v", i+1, err)
		}
	}
	// Fresh accounts keep their slots: the cap holds.
	if err := register(); err == nil {
		t.Fatal("a registration past the account cap succeeded while every account was fresh")
	}
	// One account ordered; the other registered long ago and never did.
	srv.mu.Lock()
	keptURL := ""
	for url, acct := range srv.accounts {
		acct.createdAt = time.Now().Add(-2 * time.Hour)
		if keptURL == "" {
			acct.ordered = true
			keptURL = url
		}
	}
	srv.mu.Unlock()
	if err := register(); err != nil {
		t.Fatalf("registration after an idle account aged out: %v", err)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.accounts[keptURL].status != statusValid {
		t.Fatal("an account that placed an order lost its slot")
	}
	if active := srv.activeAccountsLocked(); active != 2 {
		t.Fatalf("active accounts = %d, want 2 (the ordered one and the new one)", active)
	}
}

func TestACMEAnonymousRegistrationBudgetAppliesUnderPressure(t *testing.T) {
	srv := New(nil, AcceptAll{}).WithQuota(QuotaConfig{MaxAccounts: 10, MaxAnonymousAccountsPerWindow: 2,
		MaxNewAccountsPerSource: 100, SourceWindow: time.Hour})
	httpServer := httptest.NewServer(srv)
	t.Cleanup(httpServer.Close)
	register := func() error {
		client, err := acmekey.NewRSAClient(httpServer.URL + "/directory")
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err = client.Register(ctx, &xacme.Account{}, xacme.AcceptTOS)
		return err
	}
	// Below half the cap nothing but the per-source budget applies; from there
	// the mount takes two anonymous registrations a window.
	for i := range 7 {
		if err := register(); err != nil {
			t.Fatalf("registration %d: %v", i+1, err)
		}
	}
	if err := register(); err == nil || !strings.Contains(err.Error(), "external account binding") {
		t.Fatalf("registration past the anonymous budget: %v, want a rate limit naming external account binding", err)
	}
	srv.mu.Lock()
	active := srv.activeAccountsLocked()
	srv.mu.Unlock()
	if active != 7 {
		t.Fatalf("active accounts = %d, want 7: the mount keeps room for bound registrations", active)
	}
}
