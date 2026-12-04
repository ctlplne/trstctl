// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/tenantseal"
)

// C0491: a restore drill covers the whole deployment. With more than one
// tenant, the record each tenant reads must not carry deployment-wide counts;
// with one tenant the counts stay, because that tenant is the deployment.
func TestC0491RestoreDrillEvidenceHidesDeploymentCountsFromTenants(t *testing.T) {
	const otherTenant = "22222222-2222-2222-2222-222222222222"
	for name, tenants := range map[string][]string{
		"one tenant":  {servedTestTenant},
		"two tenants": {servedTestTenant, otherTenant},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			st := newServerTestStore(t)
			key, err := jose.GenerateRSASigningKey("audit-export")
			if err != nil {
				t.Fatal(err)
			}
			if err := st.BootstrapRestoreAdmission(ctx); err != nil {
				t.Fatal(err)
			}
			admissionProjector := projections.New(st, projections.WithRestoreDrillVerificationKeys(key.JWKS()))
			log, err := openHistoryAwareEventLog(ctx, config.NATS{
				Mode: config.NATSEmbedded, StoreDir: filepath.Join(t.TempDir(), "nats"),
			}, st, key, events.WithRequiredAppendAdmission(),
				restoreEventIngressOptionWithCustody(st, func() tenantseal.Access { return publicJournalIngressAccess{} },
					func() *projections.Projector { return admissionProjector }))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = log.Close() })
			projector := projections.New(st, projections.WithRestoreDrillVerificationKeys(key.JWKS()),
				projections.WithCanonicalEventSource(log))
			for i, tenant := range tenants {
				registered, err := log.Append(ctx, events.Event{
					ID: "c0491-tenant-" + tenant, Type: projections.EventTenantRegistered,
					TenantID: tenant, Time: time.Unix(int64(100+i), 0).UTC(),
					Data: []byte(`{"name":"restore drill tenant"}`),
				})
				if err != nil {
					t.Fatal(err)
				}
				if err := projector.Apply(ctx, registered); err != nil {
					t.Fatal(err)
				}
			}
			full := backup.DrillAttestation{
				Outcome: backup.DrillRestored, StartedAt: time.Unix(200, 0).UTC(),
				CompletedAt: time.Unix(230, 0).UTC(), RPOSeconds: 3600, RTOSeconds: 30,
				EventsRestored: 918273, EventsVerified: 918273, PostgresRecordsRestored: 645342,
				PostgresTablesRestored: map[string]int{"tenants": 2, "certificates": 31337},
				KeysVerified:           7, SecretsVerified: 4242, SealedTenantsNotOpened: 1,
				ArtifactsRestored: []string{"events", "postgres"}, FullSetRestored: true,
				StoreHealthy: true, EventLogHealthy: true, SignerHealthy: true, ServerHealthy: true,
				Detail: "replaying 918273 events and importing 645342 independent PostgreSQL records; 1 tenants keep sealed domains",
			}
			srv := &Server{
				store: st, log: log, proj: projector, restoreDrillSigner: key,
				restoreDrillRPO: 24 * time.Hour, restoreDrillRTO: time.Hour,
				restoreDrill: func(context.Context) (backup.DrillAttestation, error) { return full, nil },
			}
			if _, err := srv.RunRestoreDrillOnce(ctx); err != nil {
				t.Fatalf("RunRestoreDrillOnce: %v", err)
			}
			shared := len(tenants) > 1
			for _, tenant := range tenants {
				rows, err := st.ListAttestationsByKind(ctx, tenant, projections.RestoreDrillAttestationKind, 50)
				if err != nil || len(rows) != 1 {
					t.Fatalf("tenant %s restore-drill rows=%d err=%v", tenant, len(rows), err)
				}
				var evidence backup.SignedDrillEvidence
				if err := json.Unmarshal(rows[0].Evidence, &evidence); err != nil {
					t.Fatal(err)
				}
				if err := backup.VerifyDrillEvidence(evidence, key.JWKS()); err != nil {
					t.Fatalf("tenant %s evidence does not verify: %v", tenant, err)
				}
				att := evidence.Attestation
				if att.Outcome != backup.DrillRestored || att.RPOSeconds != 3600 || att.RTOSeconds != 30 ||
					!att.FullSetRestored || !att.StoreHealthy || !att.SignerHealthy {
					t.Fatalf("tenant %s lost the recovery verdict: %+v", tenant, att)
				}
				raw := string(rows[0].Evidence)
				leaked := att.EventsRestored != 0 || att.PostgresRecordsRestored != 0 || len(att.PostgresTablesRestored) != 0 ||
					att.KeysVerified != 0 || att.SecretsVerified != 0 || att.SealedTenantsNotOpened != 0 ||
					strings.Contains(raw, "918273") || strings.Contains(raw, "645342") || strings.Contains(raw, "31337")
				if shared && leaked {
					t.Fatalf("tenant %s can read deployment-wide counts: %s", tenant, raw)
				}
				if !shared && att.EventsRestored != 918273 {
					t.Fatalf("a single-tenant deployment lost its own counts: %+v", att)
				}
			}
			if last := srv.LastRestoreDrill(); last == nil || (shared && last.EventsRestored != 0) {
				t.Fatalf("the in-memory fallback served to tenants carries deployment counts: %+v", last)
			}
		})
	}
}
