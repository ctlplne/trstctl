// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// A token that may read notices and nothing else, as a ticket system has one, reads the names of
// a certificate, where it is installed and who owns it. The structured fields of the same notice
// keep the owner's name back.
func TestServedANoticeTellsItsReaderWhatThatReaderMaySee(t *testing.T) {
	h := newServedHarness(t, config.Protocols{})
	registerServedTenant(t, h, "notice readers")
	operator := seedScopedTokenSubject(t, h.store, h.tenant, "operator", "owners:write", "owners:read", "certs:read", "certs:write")
	status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/owners", operator, "owner", map[string]any{"kind": "user", "name": "Alice Example", "email": "alice@example.test"})
	var owner struct {
		ID string `json:"id"`
	}
	if status != http.StatusCreated || json.Unmarshal(raw, &owner) != nil {
		t.Fatalf("owner = %d %s", status, raw)
	}
	end := time.Now().Add(240 * time.Hour)
	certificate, err := h.srv.orch.RecordCertificate(t.Context(), h.tenant, store.Certificate{OwnerID: &owner.ID, Subject: "CN=merger-project.example.com",
		SANs: []string{"merger-project.example.com"}, Issuer: "CN=Secret Lab CA", Serial: "77", Fingerprint: strings.Repeat("7b", 32),
		NotAfter: &end, DeploymentLocation: "vault-room-7:/etc/ssl/merger.pem", Source: "import"})
	if err != nil {
		t.Fatal(err)
	}
	alert, err := json.Marshal(notify.Alert{Kind: notify.KindRenewalFailed, TenantID: h.tenant, OperationID: "s8-notice", OwnerID: owner.ID,
		CertificateID: certificate.ID, Severity: notify.AlertSeverityWarning, Detail: "A renewal failed."})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		_, err := orchestrator.NewOutbox(h.store).EnqueueIfAbsent(t.Context(), tx, orchestrator.Entry{TenantID: h.tenant,
			Destination: notify.DestinationAgentJob, IdempotencyKey: "s8-notice", Payload: alert})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "ticket-system", "notifications:read")
	for _, path := range []string{"/api/v1/owners", "/api/v1/certificates", "/api/v1/connectors/deliveries", "/api/v1/owners/" + owner.ID} {
		if status, _ := secretsReqKey(t, h, http.MethodGet, path, reader, "", nil); status != http.StatusForbidden {
			t.Fatalf("control: the reader of notices gets %d from %s", status, path)
		}
	}
	read := func(token string) (string, string) {
		t.Helper()
		status, raw := secretsReqKey(t, h, http.MethodGet, "/api/v1/notifications", token, "", nil)
		var list struct {
			Items []struct {
				Detail    string `json:"detail"`
				OwnerName string `json:"owner_name"`
			} `json:"items"`
		}
		if status != http.StatusOK || json.Unmarshal(raw, &list) != nil || len(list.Items) != 1 {
			t.Fatalf("notices = %d %s", status, raw)
		}
		return list.Items[0].Detail, list.Items[0].OwnerName
	}
	facts := map[string][]string{
		"certs:read":      {"merger-project.example.com", "Secret Lab CA"},
		"connectors:read": {"vault-room-7"},
		"owners:read":     {"Alice Example"},
	}
	for _, right := range []string{"", "certs:read", "connectors:read", "owners:read"} {
		scopes := []string{"notifications:read"}
		if right != "" {
			scopes = append(scopes, right)
		}
		detail, owner := read(seedScopedTokenSubject(t, h.store, h.tenant, "ticket-system-"+right, scopes...))
		for of, texts := range facts {
			for _, text := range texts {
				if strings.Contains(detail+" "+owner, text) != (of == right) {
					t.Errorf("with notifications:read and %q the notice reads %q, owner %q", right, detail, owner)
				}
			}
		}
	}
}
