// SPDX-License-Identifier: BUSL-1.1

package eventprivacy_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/eventprivacy"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest/serving"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/secrettext"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/store"
)

var lifetimeDB serving.Databases

func TestMain(m *testing.M) { os.Exit(lifetimeDB.Run(m)) }

func TestConfiguredEventLifetimeReopensAnOptedInOwnersEvidence(t *testing.T) {
	const tenant = "22222222-2222-4222-8222-222222222222"
	const email = "service-owner@example.test"
	ctx := t.Context()
	reopen := lifetimeDB.NewDatabase(t)
	st := reopen()
	source := serving.NewLocalSource(t, st, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	d := server.Deps{Store: st}
	closeSource := source.OpenForServer(t, &d)
	var recordedID, ownerID string
	var registration orchestrator.TenantRegistrationAuthority
	func() {
		srv, err := server.Build(ctx, d)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := srv.Shutdown(context.Background()); err != nil {
				t.Error(err)
			}
		}()
		orch := orchestrator.NewOrchestrator(d.Log, st, orchestrator.NewOutbox(st))
		if err := orch.RegisterTenant(ctx, tenant, "Privacy operator", "register"); err != nil {
			t.Fatal(err)
		}
		registration, err = orchestrator.ResolveLiveTenantRegistrationAuthority(ctx, d.Log, st, tenant)
		if err != nil {
			t.Fatal(err)
		}
		raw, hash, err := auth.GenerateAPIToken()
		if err != nil {
			t.Fatal(err)
		}
		defer secret.Wipe(raw)
		if _, err := st.CreateAPIToken(ctx, store.APITokenRecord{TenantID: tenant, TokenHash: hash, Subject: "records-admin", Scopes: []string{"privacy:read", "privacy:write"}}); err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(api.EventProtectionRequest{RegistrationIdentity: registration.EventID, Retention: "720h"})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/privacy/event-protection", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+secrettext.String(raw))
		req.Header.Set("Idempotency-Key", "enable-event-protection")
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusAccepted {
			t.Fatalf("enable event protection: HTTP %d: %s", w.Code, w.Body)
		}
		if err := srv.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		owner, err := orch.CreateOwner(ctx, tenant, "team", "Service owner", email)
		if err != nil {
			t.Fatal(err)
		}
		ownerID = owner.ID
		head, err := d.Log.LastSequence(ctx)
		if err != nil {
			t.Fatal(err)
		}
		err = d.Log.ExportBackupHistoryThrough(ctx, head, func(record events.BackupHistoryRecord) error {
			event, err := events.DecodeBackupHistoryEvent(record)
			if err != nil {
				return err
			}
			if event.TenantID == tenant && event.Type == projections.EventOwnerCreated {
				if event.Protection == nil || bytes.Contains(event.Data, []byte(email)) {
					t.Fatal("raw history retained an unprotected owner record")
				}
				recordedID = event.ID
			}
			return nil
		})
		if err != nil || recordedID == "" {
			t.Fatalf("missing protected owner event: %v", err)
		}
	}()
	closeSource()
	log, _ := source.WithStore(reopen()).Open(t)
	life, err := (eventprivacy.SourcePolicy{Log: log}).LatestLifetime(ctx, tenant)
	if err != nil || life.Activation == nil || life.Registration.ID != registration.EventID || life.Registration.Sequence != registration.EventSequence {
		t.Fatalf("reopened source lost the opted-in tenant lifetime: %v", err)
	}
	owner, found, err := log.EventByID(ctx, recordedID)
	var fact projections.OwnerCreated
	if err != nil || !found || owner.TenantID != tenant || json.Unmarshal(owner.Data, &fact) != nil || fact.ID != ownerID || fact.Email != email {
		t.Fatalf("reopened custody did not recover the same owner: found=%t err=%v", found, err)
	}
}
