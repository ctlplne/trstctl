// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/orchestrator"
	corestore "trstctl.com/trstctl/internal/store"
)

// One read shows every customer, the worst first, and a customer with an ended
// certificate is not healthy. A hundred customers load in about a second; the bound here allows a busy
// machine, and the log states the measured time.
func TestProviderOverviewOfAHundredCustomers(t *testing.T) {
	st, log, sink := isolatedProviderFixture(t)
	ctx := t.Context()
	now := time.Now().UTC()
	ids := make([]string, 100)
	for i := range ids {
		slug := fmt.Sprintf("customer-%03d", i)
		ids[i] = CustomerID(slug)
		tenant := Tenant{ID: ids[i], Slug: slug, Name: slug, Status: TenantActive, CreatedAt: now, UpdatedAt: now}
		if _, err := sink.Append(ctx, "provision-"+slug, AuditTenantProvisioned, ids[i], AuthorityEvent{Tenant: &tenant, EffectiveAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	certificate := func(tenantID, name string, ends time.Time) {
		t.Helper()
		begins := ends.Add(-90 * 24 * time.Hour)
		if _, err := st.UpsertCertificate(ctx, corestore.Certificate{TenantID: tenantID, Subject: name, Fingerprint: name,
			NotBefore: &begins, NotAfter: &ends, Source: "import"}); err != nil {
			t.Fatal(err)
		}
	}
	certificate(ids[40], "ended", now.Add(-25*24*time.Hour))
	certificate(ids[41], "soon", now.Add(20*24*time.Hour))
	certificate(ids[42], "fine", now.Add(80*24*time.Hour))
	if err := st.WithTenant(ctx, ids[43], func(tx pgx.Tx) error {
		return st.ApplyProviderPermissionsSetTx(ctx, tx, corestore.ProviderPermissions{TenantID: ids[43],
			Operations: map[string]string{"read": "refuse"}, SetBy: "alice", SetAt: now})
	}); err != nil {
		t.Fatal(err)
	}

	pg := NewPGStore(st)
	handler := NewHandler(Config{License: providerLicense(t, 200), Store: pg, Telemetry: pg, TenantPermissions: pg,
		Mutations: sink, Idempotency: orchestrator.NewIdempotency(st), Authenticator: stubAuth{accept: "Bearer op"},
		Delegations: fullyDelegated("op-1", ids...), Activity: NewEventLogActivitySource(log)})
	get := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("Authorization", "Bearer op")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, w.Code, w.Body.String())
		}
		return w
	}
	for _, load := range []string{"first", "second"} {
		started := time.Now()
		answer := get("/provider/v1/overview")
		took := time.Since(started)
		t.Logf("%s load of 100 customers took %s", load, took)
		if load == "second" && took > 5*time.Second {
			t.Errorf("100 customers took %s; a lightly loaded machine needs under a second", took)
		}
		var body struct {
			Customers []CustomerOverview `json:"customers"`
		}
		if err := json.Unmarshal(answer.Body.Bytes(), &body); err != nil || len(body.Customers) != 100 {
			t.Fatalf("overview = %d customers, %v", len(body.Customers), err)
		}
		first, second, third := body.Customers[0], body.Customers[1], body.Customers[2]
		if first.TenantID != ids[40] || first.State != OverviewAttention || first.Condition.CertificatesEnded != 1 ||
			second.TenantID != ids[41] || second.Condition.Ending30Days != 1 || third.State != OverviewNotShared || third.Condition != nil {
			t.Fatalf("worst first = %+v / %+v / %+v", first, second, third)
		}
	}
	var health TenantSnapshot
	if err := json.Unmarshal(get("/provider/v1/tenants/"+ids[40]+"/health").Body.Bytes(), &health); err != nil || health.Health == "healthy" {
		t.Fatalf("health of a customer with an ended certificate = %+v %v", health, err)
	}
	csv := get("/provider/v1/overview?format=csv&state=attention&sort=name").Body.String()
	if lines := strings.Count(strings.TrimSpace(csv), "\n"); lines != 2 {
		t.Fatalf("CSV of the customers that need attention has %d rows, want 2:\n%s", lines, csv)
	}
}
