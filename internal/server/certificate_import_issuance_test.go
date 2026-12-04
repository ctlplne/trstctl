// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
)

func TestServedImportSourceLabelCannotAssertIssuance(t *testing.T) {
	h := newServedHarnessWithEventOptions(t, config.Protocols{}, []events.OpenOption{events.WithRequiredPrivacyEventPolicies()})
	registerServedTenant(t, h, "Imported certificate tenant fixture")
	token := seedScopedToken(t, h.store, h.tenant, "certs:write", "certs:read")
	countFacts := func() (total, unexpected int) {
		t.Helper()
		if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
			if err := tx.QueryRow(t.Context(), `SELECT count(*) FROM certificates WHERE tenant_id=$1`, h.tenant).Scan(&total); err != nil {
				return err
			}
			return tx.QueryRow(t.Context(), `SELECT count(*) FROM certificate_metadata_receipts WHERE tenant_id=$1 AND issuance_status IS DISTINCT FROM 'not_mint'`, h.tenant).Scan(&unexpected)
		}); err != nil {
			t.Fatal(err)
		}
		return total, unexpected
	}
	// Labels trstctl reserves for its own observations are refused outright, so an
	// import can never claim trstctl issued the certificate.
	for index, source := range []string{"issued", "protocol:acme"} {
		t.Run(source, func(t *testing.T) {
			code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/certificates", token, fmt.Sprintf("import-label-%d", index), map[string]any{"pem": servedCloudCertPEM(t, "import.example.test"), "source": source})
			if code != http.StatusBadRequest {
				t.Fatalf("reserved source import status=%d body=%s; want 400", code, body)
			}
			if total, unexpected := countFacts(); total != 0 || unexpected != 0 {
				t.Errorf("refused import left %d certificates and %d issuance facts", total, unexpected)
			}
		})
	}
	// An operator-chosen label is stored as given and asserts no issuance.
	for index, source := range []string{"import:agent-report", "external-ca:owned-authority"} {
		t.Run(source, func(t *testing.T) {
			code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/certificates", token, fmt.Sprintf("import-label-ok-%d", index), map[string]any{"pem": servedCloudCertPEM(t, "import.example.test"), "source": source})
			if code != http.StatusCreated {
				t.Fatalf("import status=%d body=%s", code, body)
			}
			var imported struct {
				Source string `json:"source"`
			}
			if err := json.Unmarshal(body, &imported); err != nil {
				t.Fatal(err)
			}
			if imported.Source != source {
				t.Error("operator's source label was changed")
			}
			if _, unexpected := countFacts(); unexpected != 0 {
				t.Errorf("ordinary import created %d mint or unverified-issuance facts; want no issuance assertion", unexpected)
			}
		})
	}
}
