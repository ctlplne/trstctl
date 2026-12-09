// SPDX-License-Identifier: BUSL-1.1

package acme_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"testing"

	xacme "golang.org/x/crypto/acme"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/acmekey"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/eventstest/serving"
	"trstctl.com/trstctl/internal/orchestrator"
	acmesrv "trstctl.com/trstctl/internal/protocols/acme"
)

const acmeTestTenant = "14d45bc4-5bc4-40eb-afbf-96703a185c8f"

var acmeDatabases serving.Databases

func TestMain(m *testing.M) { os.Exit(acmeDatabases.Run(m)) }

func openACMEStateLog(t *testing.T) *events.Log {
	t.Helper()
	return acmeDatabases.TenantLog(t, acmeTestTenant)
}

func acmeTestRegistration(t *testing.T, log *events.Log) events.Event {
	t.Helper()
	registration, found, err := log.EventAtSequence(t.Context(), 1)
	if err != nil || !found || registration.Type != "tenant.registered" || registration.TenantID != acmeTestTenant {
		t.Fatalf("read original ACME tenant registration: found=%v err=%v", found, err)
	}
	return registration
}

func rewriteBaseURL(t *testing.T, rawURL, base string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse %q: %v", rawURL, err)
	}
	b, err := url.Parse(base)
	if err != nil {
		t.Fatalf("parse %q: %v", base, err)
	}
	u.Scheme = b.Scheme
	u.Host = b.Host
	return u.String()
}

func TestACMEStateRebuildsFromEventLogAfterRestart(t *testing.T) {
	ctx := context.Background()
	cfg := config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()}
	log, err := eventstest.OpenFixture(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	const tenantID = "tenant-acme-state"

	// Preserve the historical malformed foreign account and unknown event.
	exerciseACMERestart(t, tenantID, log, func() *events.Log {
		if _, err := log.Append(ctx, events.Event{Type: "test.unrelated", TenantID: tenantID, Data: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
		if _, err := log.Append(ctx, events.Event{Type: "acme.account.upserted", TenantID: "other-tenant", Data: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
		if err := log.Close(); err != nil {
			t.Fatal(err)
		}
		reopened, err := eventstest.OpenFixture(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = reopened.Close() })
		return reopened
	})
}

func TestACMEProtectedStateRebuildsFromEventLogAfterRestart(t *testing.T) {
	ctx := t.Context()
	st := acmeDatabases.Open(t)
	source := serving.NewLocalSource(t, st, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	log, closeSource := source.Open(t)
	orch := orchestrator.NewOrchestrator(log, st, nil)
	const neighbor = "52ae4196-ffa7-490d-9779-63be9741fd04"
	for _, tenant := range []string{acmeTestTenant, neighbor} {
		if err := orch.RegisterTenant(ctx, tenant, "ACME enrollment", "register"); err != nil {
			t.Fatal(err)
		}
	}
	exerciseACMERestart(t, acmeTestTenant, log, func() *events.Log {
		if err := orch.RenameTenant(ctx, acmeTestTenant, "Updated ACME enrollment"); err != nil {
			t.Fatal(err)
		}
		other, err := acmesrv.New(mustBuiltin(t), acmesrv.AcceptAll{}).WithStateLog(ctx, neighbor, log)
		if err != nil {
			t.Fatal(err)
		}
		endpoint := httptest.NewServer(other)
		defer endpoint.Close()
		client, err := acmekey.NewClient(endpoint.URL + "/directory")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Register(ctx, &xacme.Account{}, xacme.AcceptTOS); err != nil {
			t.Fatal(err)
		}
		closeSource()
		reopened, _ := source.Open(t)
		return reopened
	})
}

func exerciseACMERestart(t *testing.T, tenantID string, log *events.Log, restart func() *events.Log) {
	t.Helper()
	ctx := t.Context()
	srv1, err := acmesrv.New(mustBuiltin(t), acmesrv.AcceptAll{}).WithStateLog(ctx, tenantID, log)
	if err != nil {
		t.Fatalf("first ACME state log bind: %v", err)
	}
	ts1 := httptest.NewServer(srv1)

	client, err := acmekey.NewRSAClient(ts1.URL + "/directory")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Register(ctx, &xacme.Account{}, xacme.AcceptTOS); err != nil {
		t.Fatalf("register: %v", err)
	}
	order, err := client.AuthorizeOrder(ctx, xacme.DomainIDs("restart.acme.test"))
	if err != nil {
		t.Fatalf("authorize order: %v", err)
	}
	var acceptedToken string
	for _, authzURL := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, authzURL)
		if err != nil {
			t.Fatalf("get authorization: %v", err)
		}
		for _, chal := range authz.Challenges {
			if chal.Type != "http-01" {
				continue
			}
			acceptedToken = chal.Token
			if _, err := client.Accept(ctx, chal); err != nil {
				t.Fatalf("accept challenge: %v", err)
			}
		}
		if _, err := client.WaitAuthorization(ctx, authzURL); err != nil {
			t.Fatalf("wait authorization: %v", err)
		}
	}
	if order, err = client.WaitOrder(ctx, order.URI); err != nil {
		t.Fatalf("wait order: %v", err)
	}
	activity := srv1.DomainValidationActivities(10)
	if len(activity) != 1 {
		t.Fatalf("domain-validation activity rows = %d, want 1: %+v", len(activity), activity)
	}
	if activity[0].Domain != "restart.acme.test" || activity[0].OrderStatus != "ready" ||
		activity[0].AuthorizationStatus != "valid" || activity[0].ValidatedMethod != "http-01" ||
		!slices.Equal(activity[0].ChallengeMethods, []string{"http-01", "dns-01", "tls-alpn-01"}) {
		t.Fatalf("domain-validation activity = %+v", activity[0])
	}
	activityJSON, err := json.Marshal(activity)
	if err != nil {
		t.Fatalf("marshal domain-validation activity: %v", err)
	}
	if acceptedToken == "" || bytes.Contains(activityJSON, []byte(acceptedToken)) || bytes.Contains(activityJSON, []byte(client.KID)) {
		t.Fatalf("sanitized domain-validation activity leaked challenge/account material: %s", activityJSON)
	}
	der, certURL, err := client.CreateOrderCert(ctx, order.FinalizeURL, buildCSR(t, "restart.acme.test", []string{"restart.acme.test"}), true)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	if len(der) == 0 {
		t.Fatal("create cert returned no leaf")
	}
	leafDER := der[0]
	leafInfo, err := certinfo.Inspect(leafDER)
	if err != nil {
		t.Fatalf("inspect leaf: %v", err)
	}
	certID, err := certinfo.ARICertID(leafDER)
	if err != nil {
		t.Fatalf("ARI certID: %v", err)
	}
	ts1.Close()
	log = restart()

	srv2, err := acmesrv.New(mustBuiltin(t), acmesrv.AcceptAll{}).WithStateLog(ctx, tenantID, log)
	if err != nil {
		t.Fatalf("restart ACME state log bind: %v", err)
	}
	ts2 := httptest.NewServer(srv2)
	t.Cleanup(ts2.Close)
	replayedActivity := srv2.DomainValidationActivities(10)
	if len(replayedActivity) != 1 || replayedActivity[0].Domain != "restart.acme.test" ||
		replayedActivity[0].OrderStatus != "valid" || replayedActivity[0].ValidatedMethod != "http-01" {
		t.Fatalf("replayed domain-validation activity = %+v", replayedActivity)
	}

	restartedClient := &xacme.Client{
		Key:          client.Key,
		DirectoryURL: ts2.URL + "/directory",
		KID:          client.KID,
	}
	fetched, err := restartedClient.FetchCert(ctx, rewriteBaseURL(t, certURL, ts2.URL), true)
	if err != nil {
		t.Fatalf("fetch cert after restart: %v", err)
	}
	if len(fetched) == 0 || !bytes.Equal(fetched[0], leafDER) {
		t.Fatalf("restarted fetch returned leaf %x, want %x", fetched, leafDER)
	}

	if _, _, err := fetchRenewalInfo(t, ts2.URL+"/acme/renewal-info", certID); err != nil {
		t.Fatalf("fetch ARI after restart: %v", err)
	}

	if err := restartedClient.RevokeCert(ctx, nil, leafDER, xacme.CRLReasonCessationOfOperation); err != nil {
		t.Fatalf("revoke after restart: %v", err)
	}
	if serial, ok := srv2.IsRevoked(leafInfo.SHA256Fingerprint); !ok || serial != leafInfo.SerialNumber {
		t.Fatalf("restarted server revocation = (%q, %v), want (%q, true)", serial, ok, leafInfo.SerialNumber)
	}
}
