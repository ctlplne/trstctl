// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
)

// The renewal plan lists the 500 certificates that expire first. What is behind them was
// treated as absent: the plan counted 500 at most, an identity's own page said nothing
// about its renewal, and a posture rule never renewed it.
func TestServedRenewalReachesEveryIdentityOfALargeEstate(t *testing.T) {
	const others = 600
	const allowAll = "package trstctl.policy\ndefault allow := false\nallow if { true }\n"
	h := newOperatingServedHarness(t, config.Protocols{}, withDeliveringConnector("azure-keyvault"), func(d *Deps) {
		d.EnablePolicyGate = true
		d.PolicyModule = allowAll
		d.LifecycleRenewBefore = 24 * time.Hour
	})
	tok := seedScopedToken(t, h.store, h.tenant,
		"owners:read", "owners:write", "identities:read", "identities:write",
		"certs:read", "certs:issue", "connectors:read", "connectors:write", "lifecycle:read", "policy:read", "policy:write")
	call := func(method, path string, in any, want int, out any) {
		t.Helper()
		status, body := secretsReq(t, h, method, path, tok, in)
		if status != want {
			t.Fatalf("%s %s = %d %s; want %d", method, path, status, body, want)
		}
		if err := json.Unmarshal(body, out); err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
	}
	var owner, last struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	call(http.MethodPost, "/api/v1/owners", map[string]any{"kind": "workload", "name": "estate"}, http.StatusCreated, &owner)
	call(http.MethodPost, "/api/v1/identities", map[string]any{
		"kind": "x509_certificate", "name": "last.estate.test", "owner_id": owner.ID,
		"attributes": map[string]any{"connector": "azure-keyvault", "target": "edge-last"},
	}, http.StatusCreated, &last)
	for _, to := range []string{"issued", "deployed"} {
		transitionBurstIdentity(t, h, tok, last.ID, to, "large estate")
		if err := h.srv.Drain(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(t.Context(), query, args...)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	// All of the others expire before it does, and none is due yet.
	exec(`INSERT INTO identities (id, tenant_id, kind, name, owner_id, status)
		SELECT md5('estate-'||n)::uuid, $1, 'x509_certificate', 'host-'||n||'.estate.test', $2, 'deployed' FROM generate_series(1, $3::int) n`,
		h.tenant, owner.ID, others)
	exec(`INSERT INTO certificates (id, tenant_id, owner_id, subject, sans, issuer, serial, fingerprint, source, status, not_before, not_after)
		SELECT md5('estate-cert-'||n)::uuid, $1, $2, 'CN=host-'||n, ARRAY['host-'||n||'.estate.test'], 'CA', 'estate-'||n, md5('a'||n)||md5('b'||n), 'issued', 'active',
		       now() - interval '1 day', now() + interval '3 days' FROM generate_series(1, $3::int) n`, h.tenant, owner.ID, others)

	type plan struct {
		Summary struct {
			Monitored int `json:"monitored"`
			DueNow    int `json:"due_now"`
		} `json:"summary"`
		Items []struct {
			IdentityID string `json:"identity_id"`
		} `json:"items"`
	}
	var before plan
	call(http.MethodGet, "/api/v1/lifecycle/automation-plan", nil, http.StatusOK, &before)
	if before.Summary.Monitored != others+1 || before.Summary.DueNow != 0 || len(before.Items) != 500 {
		t.Errorf("the plan watches %d identities, %d due, and lists %d; want %d, none due, and 500", before.Summary.Monitored, before.Summary.DueNow, len(before.Items), others+1)
	}
	for _, item := range before.Items {
		if item.IdentityID == last.ID {
			t.Fatal("the identity of this test is among the first 500, so the test shows nothing")
		}
	}
	var application struct {
		Renewal struct {
			NotAfter *time.Time `json:"not_after"`
			Source   string     `json:"source"`
		} `json:"renewal"`
	}
	call(http.MethodGet, "/api/v1/identities/"+last.ID+"/application", nil, http.StatusOK, &application)
	if application.Renewal.NotAfter == nil || application.Renewal.Source != "not_due" {
		t.Errorf("the identity's own page says %+v about its renewal; want its expiry and that nothing is due", application.Renewal)
	}

	var version struct {
		ID string `json:"id"`
	}
	call(http.MethodPost, "/api/v1/policy/versions", map[string]any{
		"kind": "lifecycle", "description": "renew one", "change_ref": "github:security/posture#1", "evidence_refs": []string{"pr:1"},
		"module": allowAll + `
certificate_posture contains {"rule": "renew-the-last", "severity": "high", "reason": "replace it", "remediation": "renew"} if {
	input.action == "certificate_posture"
	endswith(input.certificate.subject, "last.estate.test")
}
`}, http.StatusCreated, &version)
	var activated any
	call(http.MethodPost, "/api/v1/policy/versions/"+version.ID+"/activate", map[string]any{"reason": "reviewed", "evidence_refs": []string{"pr:1"}}, http.StatusOK, &activated)
	if queued, err := h.srv.RunLifecycleOnce(t.Context()); err != nil || queued != 1 {
		t.Errorf("the sweep with the posture rule queued %d renewals, %v; want one", queued, err)
	}
	if call(http.MethodGet, "/api/v1/identities/"+last.ID, nil, http.StatusOK, &last); last.Status != "renewing" {
		t.Errorf("the identity that the posture rule names is %s; want renewing", last.Status)
	}

	// More are due than the plan lists. It counts them all.
	exec(`UPDATE certificates SET not_after = now() + interval '12 hours' WHERE tenant_id = $1 AND serial LIKE 'estate-%' AND serial <> 'estate-1'`, h.tenant)
	var after plan
	call(http.MethodGet, "/api/v1/lifecycle/automation-plan", nil, http.StatusOK, &after)
	if after.Summary.Monitored != others+1 || after.Summary.DueNow != others-1 || len(after.Items) != 500 {
		t.Errorf("the plan watches %d identities, %d due, and lists %d; want %d, %d due, and 500", after.Summary.Monitored, after.Summary.DueNow, len(after.Items), others+1, others-1)
	}
}

// The console and the command line read these lists and counts for an estate with more rows
// than one page.
func TestServedCountsCoverEveryRowOfALargeEstate(t *testing.T) {
	const size = 250
	h := newOperatingServedHarness(t, config.Protocols{})
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		for _, insert := range []string{
			`INSERT INTO owners (id, tenant_id, kind, name) SELECT md5('owner-'||n)::uuid, $1, 'team', 'team-'||n FROM generate_series(1, $2::int) n`,
			`INSERT INTO agents (id, tenant_id, name, status, version) SELECT md5('agent-'||n)::uuid, $1, 'agent-'||n, 'active', '1.0.0' FROM generate_series(1, $2::int) n`,
			`INSERT INTO identities (id, tenant_id, kind, name, owner_id, status)
				SELECT md5('identity-'||n)::uuid, $1, 'x509_certificate', 'host-'||n||'.estate.test', md5('owner-'||n)::uuid, 'deployed' FROM generate_series(1, $2::int) n`,
			// The first 200 are served for those identities, 30 were found by a scan, and an ACME
			// client renews 20. Ten of the found ones expire within 47 days, one tomorrow.
			`INSERT INTO certificates (id, tenant_id, owner_id, subject, sans, issuer, serial, fingerprint, key_algorithm, source, issuance_idempotency_key, status, not_before, not_after, created_at)
				SELECT md5('cert-'||n)::uuid, $1, CASE WHEN n <= 200 THEN md5('owner-'||n)::uuid END, 'CN=host-'||n, ARRAY['host-'||n||'.estate.test'], 'CA', 'estate-'||n, md5('a'||n)||md5('b'||n),
				       CASE WHEN n % 10 = 0 THEN 'ML-DSA-65' ELSE 'ECDSA-P256' END,
				       CASE WHEN n <= 200 THEN 'issued' WHEN n <= 230 THEN 'discovery:scan' ELSE 'protocol:acme' END, CASE WHEN n > 230 THEN 'protocol-issue:'||n ELSE '' END, 'active', now() - interval '100 days',
				       now() + CASE WHEN n = 201 THEN interval '1 day' WHEN n BETWEEN 202 AND 210 THEN interval '20 days' ELSE interval '200 days' END,
				       now() - (n % 5) * interval '1 day' FROM generate_series(1, $2::int) n`,
			`INSERT INTO connector_delivery_receipts (id, tenant_id, identity_id, destination, connector, target, fingerprint, status, idempotency_key, created_at, updated_at)
				SELECT md5('receipt-'||n)::uuid, $1, md5('identity-'||n)::uuid, 'connector.deploy', 'nginx', 'host-'||n, md5('a'||n)||md5('b'||n), 'verified', 'delivery-'||n, now(), now() FROM generate_series(1, 200) n WHERE $2::int > 0`,
		} {
			if _, err := tx.Exec(t.Context(), insert, h.tenant, size); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	tok := seedScopedToken(t, h.store, h.tenant, "owners:read", "agents:read", "identities:read", "certs:read", "discovery:read", "access:read", "risk:read", "nhi:read")
	read := func(path string, out any) {
		t.Helper()
		status, body := secretsReq(t, h, http.MethodGet, path, tok, nil)
		if status != http.StatusOK || json.Unmarshal(body, out) != nil {
			t.Fatalf("GET %s = %d %.300s", path, status, body)
		}
	}
	for _, list := range []string{"owners", "agents", "identities"} {
		var page struct {
			Items  []json.RawMessage `json:"items"`
			Agents []json.RawMessage `json:"agents"`
			Next   string            `json:"next_cursor"`
		}
		read("/api/v1/"+list+"?limit=1000", &page)
		if got := len(page.Items) + len(page.Agents); got != size || page.Next != "" {
			t.Errorf("one page of %s has %d rows and the cursor %q; want all %d", list, got, page.Next, size)
		}
		if status, body := secretsReq(t, h, http.MethodGet, "/api/v1/"+list+"?limit=1001", tok, nil); status != http.StatusBadRequest {
			t.Errorf("a page of 1001 %s = %d %s; want 400", list, status, body)
		}
	}

	var health struct {
		Summary struct {
			Active     int `json:"active"`
			Expiring7d int `json:"expiring_7d"`
		} `json:"summary"`
		KeyAlgorithms []struct {
			Name  string `json:"name"`
			Count int    `json:"count"`
		} `json:"key_algorithms"`
		RecordedByDay []struct {
			Day   string `json:"day"`
			Count int    `json:"count"`
		} `json:"recorded_by_day"`
		ExpiringByDay []struct {
			Day   string `json:"day"`
			Count int    `json:"count"`
		} `json:"expiring_by_day"`
		Renewal struct {
			Automatic         int `json:"automatic"`
			ClientRenewed     int `json:"client_renewed"`
			Manual            int `json:"manual"`
			ManualExpiring47d int `json:"manual_expiring_47d"`
		} `json:"renewal"`
	}
	read("/api/v1/certificates/health", &health)
	if health.Summary.Active != size || health.Summary.Expiring7d != 1 || len(health.KeyAlgorithms) != 2 ||
		health.KeyAlgorithms[0].Name != "ECDSA-P256" || health.KeyAlgorithms[0].Count != 225 || health.KeyAlgorithms[1].Count != 25 {
		t.Errorf("health counts %+v and %+v; want 250 active, one that expires within a week, 225 ECDSA and 25 ML-DSA", health.Summary, health.KeyAlgorithms)
	}
	if health.Renewal.Automatic != 200 || health.Renewal.ClientRenewed != 20 || health.Renewal.Manual != 30 || health.Renewal.ManualExpiring47d != 10 {
		t.Errorf("renewal counts %+v; want 200 renewed by trstctl, 20 by their client, 30 manual, 10 of them within 47 days", health.Renewal)
	}
	if len(health.RecordedByDay) != 5 || health.RecordedByDay[0].Count != 50 || len(health.ExpiringByDay) != 2 ||
		health.ExpiringByDay[0].Count != 1 || health.ExpiringByDay[0].Day != time.Now().UTC().Add(24*time.Hour).Format(time.DateOnly) || health.ExpiringByDay[1].Count != 9 {
		t.Errorf("by day: recorded %+v, expiring %+v; want 5 days with 50 each, then 1 tomorrow and 9 later", health.RecordedByDay, health.ExpiringByDay)
	}

	var scores, allScores struct {
		Credentials []struct {
			ID string `json:"credential_id"`
		} `json:"credentials"`
		Total int `json:"total"`
	}
	read("/api/v1/risk/credentials", &allScores)
	read("/api/v1/risk/credentials?limit=3", &scores)
	if len(allScores.Credentials) != size || allScores.Total != size || len(scores.Credentials) != 3 || scores.Total != size || scores.Credentials[2] != allScores.Credentials[2] {
		t.Errorf("risk list has %d of %d rows, with a limit %d of %d", len(allScores.Credentials), allScores.Total, len(scores.Credentials), scores.Total)
	}
	var priorities struct {
		Priorities []struct {
			Subject string `json:"subject"`
		} `json:"priorities"`
		Summary struct {
			Total int `json:"total_analyzed"`
		} `json:"summary"`
	}
	read("/api/v1/risk/contextual-priorities?limit=2", &priorities)
	if len(priorities.Priorities) != 2 || priorities.Summary.Total < size {
		t.Errorf("priorities: %d rows of %d", len(priorities.Priorities), priorities.Summary.Total)
	}
	var inventory struct {
		Items   []json.RawMessage `json:"items"`
		Summary struct {
			Total int `json:"total_records"`
		} `json:"record_summary"`
	}
	read("/api/v1/nhi/inventory?limit=0", &inventory)
	if len(inventory.Items) != 0 || inventory.Items == nil || inventory.Summary.Total < 3*size {
		t.Errorf("inventory: %d rows of %d", len(inventory.Items), inventory.Summary.Total)
	}
	var owned struct {
		Items []struct {
			Name  string `json:"display_name"`
			Owner struct {
				Name string `json:"name"`
			} `json:"owner"`
		} `json:"items"`
		Summary map[string]int `json:"summary"`
	}
	read("/api/v1/ownership/attribution?match=HOST-249.estate.test", &owned)
	if len(owned.Items) != 1 || owned.Items[0].Owner.Name != "team-249" || owned.Summary["total"] < 3*size {
		t.Errorf("attribution of one record: %+v, summary %v", owned.Items, owned.Summary)
	}
	for _, path := range []string{"/api/v1/risk/credentials?limit=-1", "/api/v1/nhi/inventory?limit=x", "/api/v1/certificates?needs_action=yes", "/api/v1/certificates?status=bogus"} {
		if status, body := secretsReq(t, h, http.MethodGet, path, tok, nil); status != http.StatusBadRequest {
			t.Errorf("GET %s = %d %s; want 400", path, status, body)
		}
	}

	// A person has to look at the ten found certificates that end within 30 days, at one that
	// expired in service, and at one whose renewal failed. Not at one that ends in three days
	// and is renewed by itself.
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		for _, update := range []string{
			`UPDATE certificates SET not_after = now() - interval '1 hour' WHERE tenant_id = $1 AND id = md5('cert-9')::uuid`,
			`UPDATE certificates SET not_after = now() + interval '3 days' WHERE tenant_id = $1 AND id = md5('cert-11')::uuid`,
			`UPDATE identities SET status = 'renewal_failed' WHERE tenant_id = $1 AND id = md5('identity-7')::uuid`,
		} {
			if _, err := tx.Exec(t.Context(), update, h.tenant); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var attention struct {
		Windows      []int `json:"expiring_by_15_days"`
		WithoutOwner int   `json:"without_owner"`
		Renewal      struct {
			NeedsAction int `json:"needs_action"`
		} `json:"renewal"`
	}
	read("/api/v1/certificates/health", &attention)
	if !slices.Equal(attention.Windows, []int{2, 9, 0, 0, 0, 0}) || attention.WithoutOwner != 50 {
		t.Errorf("windows of 15 days %v, %d without an owner; want two, nine and nothing later, and 50", attention.Windows, attention.WithoutOwner)
	}
	var subjects []string
	for next, pages := "", 0; pages == 0 || next != "" && pages < 10; pages++ {
		var page struct {
			Items []struct {
				Subject string `json:"subject"`
			} `json:"items"`
			Next string `json:"next_cursor"`
		}
		read("/api/v1/certificates?needs_action=true&limit=5&cursor="+next, &page)
		for _, item := range page.Items {
			subjects = append(subjects, item.Subject)
		}
		next = page.Next
	}
	if attention.Renewal.NeedsAction != 12 || len(subjects) != 12 || subjects[0] != "CN=host-9" || subjects[1] != "CN=host-201" || subjects[11] != "CN=host-7" {
		t.Errorf("%d certificates need action, and the list names %v; want 12, first the expired one and last the one whose renewal failed", attention.Renewal.NeedsAction, subjects)
	}
	var found struct {
		Items []json.RawMessage `json:"items"`
	}
	if read("/api/v1/certificates?needs_action=true&q=host-20", &found); len(found.Items) != 9 {
		t.Errorf("a search among them finds %d, want 9", len(found.Items))
	}
}
