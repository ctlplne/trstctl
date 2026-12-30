// SPDX-License-Identifier: LicenseRef-trstctl-EE

package pamcases_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/estate"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/historycontinuity"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// A recording of another installation counts only when the keys that the
// installation registered here signed it and its content is what was signed.
func TestARecordingOfAnotherInstallation(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if err := f.st.WithExtraMigrations(estate.MigrationsFS()).Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	remote, err := jose.GenerateRSASigningKey("remote-audit")
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := remote.PublicJWKS()
	if err != nil {
		t.Fatal(err)
	}
	installation := uuid.NewString()
	if err := f.st.WithTenant(ctx, f.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO estate_installations (tenant_id, installation_id, name, business_unit, method, url, share_id,
			center, public_jwks, data, interval_minutes, ca_pem, private_egress, registered_at)
			VALUES ($1, $2, 'germany', 'emea', 'file', '', $3, 'hq', $4, '{}', 0, '', '{}', now())`, f.tenant, installation, uuid.NewString(), string(jwks))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	frames := []json.RawMessage{
		json.RawMessage(`{"t":1000,"e":"request","kind":"exec","v":"truncate-the-replica \u003e log"}`),
		json.RawMessage(`{"t":2000,"s":"out","d":"b2sK"}`),
	}
	var chunk []byte
	for _, frame := range frames {
		chunk = append(append(chunk, frame...), '\n')
	}
	manifest := []byte(fmt.Sprintf(`{"session_id":%q,"gateway_agent_id":"gw","started_at":%q,"sealed_at":%q,"bytes":%d,"chunks":[{"sha256":%q,"size":%d}]}`,
		uuid.NewString(), time.Now().Add(-time.Hour).UTC().Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339),
		len(chunk), fmt.Sprintf("%x", crypto.SHA256Sum(chunk)), len(chunk)))
	signature, err := remote.SignArtifact(jose.ArtifactPAMRecordingManifest, manifest)
	if err != nil {
		t.Fatal(err)
	}
	other, err := f.signer.SignArtifact(jose.ArtifactPAMRecordingManifest, manifest)
	if err != nil {
		t.Fatal(err)
	}
	id := f.open()
	path := "/" + id + "/evidence"
	body := func(installation, signature string, frames []json.RawMessage) map[string]any {
		return map[string]any{"installation_id": installation, "manifest_signature": signature, "frames": frames}
	}
	f.want(http.StatusNotFound, lead, "POST", path, body(uuid.NewString(), signature, frames), "not registered here")
	f.want(http.StatusBadRequest, lead, "POST", path, body(installation, other, frames), "does not verify")
	changed := []json.RawMessage{json.RawMessage(strings.Replace(string(frames[0]), "truncate", "preserve", 1)), frames[1]}
	f.want(http.StatusBadRequest, lead, "POST", path, body(installation, signature, changed), "changed or cut")
	f.want(http.StatusBadRequest, lead, "POST", path, body(installation, signature, frames[:1]), "changed or cut")
	f.want(http.StatusOK, lead, "POST", path, body(installation, signature, frames))
	// A browser writes the same frame without the escape.
	rewritten := []json.RawMessage{json.RawMessage(strings.Replace(string(frames[0]), `\u003e`, ">", 1)), frames[1]}
	f.want(http.StatusOK, second, "POST", path, body(installation, signature, rewritten))
	raw := f.want(http.StatusOK, second, "GET", "/"+id+"/timeline", nil, "truncate-the-replica", "germany", "signed recording of another installation")
	if strings.Count(string(raw), "truncate-the-replica") != 1 {
		t.Fatalf("added twice: %s", raw)
	}
}

// Erasing a person takes their name out of the case and out of what was written,
// in the read model and in the history.
func TestErasingAPersonReachesACase(t *testing.T) {
	ctx := context.Background()
	key, err := jose.GenerateRSASigningKey("cases-privacy")
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true},
		events.WithRequiredPrivacyEventPolicies(),
		events.WithHistoryRewriteCoordinator(store.NewHistoryRewriteCoordinator(f.st)),
		events.WithHistoryRewriteContinuityVerifier(historycontinuity.NewReceiptVerifier(key)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	f.log = log
	f.start()
	orch := orchestrator.NewOrchestrator(log, f.st, orchestrator.NewOutbox(f.st), orchestrator.WithTenantDataRewriteOptions(
		events.WithTenantDataContinuity(historycontinuity.NewReceiptSigner(key)),
		events.WithTenantDataCutoverPreparation(f.st.PrepareTenantDataCutover),
		events.WithTenantDataAuditContinuity(historycontinuity.AuditCheckpointProvider(f.st))))
	f.tenant = uuid.NewString()
	if err := orch.RegisterTenant(ctx, f.tenant, "Erasure", "erasure-"+f.tenant); err != nil {
		t.Fatal(err)
	}
	const pat = "pat@example.com"
	id := f.open(pat)
	f.want(http.StatusOK, lead, "POST", "/"+id+"/notes", map[string]any{"body": pat + " ran the job", "readers": []string{"ivo"}})
	f.want(http.StatusOK, lead, "POST", "/"+id+"/lines", map[string]any{"happened_at": time.Now().Add(-time.Hour), "text": "Phone call with " + pat})
	if _, err := orch.ErasePrivacySubject(ctx, f.tenant, pat, "asked to be forgotten"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/" + id, "/" + id + "/notes", "/" + id + "/timeline"} {
		if raw := f.want(http.StatusOK, lead, "GET", path, nil); strings.Contains(string(raw), pat) {
			t.Fatalf("%s still names the person: %s", path, raw)
		}
	}
	if err := log.Replay(ctx, 0, func(e events.Event) error {
		if strings.HasPrefix(e.Type, "pam.case.") && strings.Contains(string(e.Data), pat) {
			t.Errorf("%s still names the person: %s", e.Type, e.Data)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
