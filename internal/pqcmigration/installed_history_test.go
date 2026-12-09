// SPDX-License-Identifier: BUSL-1.1

package pqcmigration_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest/serving"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/pqcmigration"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/sshtrustrollout"
	"trstctl.com/trstctl/internal/store"
)

var migrationDatabases serving.Databases

func TestMain(m *testing.M) { os.Exit(migrationDatabases.Run(m)) }

func TestQueuedMigrationSurvivesProtectedSourceRestart(t *testing.T) {
	const (
		tenant   = "d940bc51-8770-480c-82ae-20f868c41951"
		neighbor = "5117b14f-8ed8-41c1-9a36-66c1576821ee"
	)
	ctx := t.Context()
	openDatabase := migrationDatabases.NewDatabase(t)
	st := openDatabase()
	source := serving.NewLocalSource(t, st, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	open := func() (*server.Server, *events.Log, func()) {
		t.Helper()
		runtime := pqcmigration.NewRuntime(st)
		d := server.Deps{Store: st, LicensedProjectionOptions: runtime.ProjectionOptions, LicensedAPIOptionsFactory: runtime.APIOptionsFactory}
		closeSource := source.OpenForServer(t, &d)
		srv, err := server.Build(ctx, d)
		if err != nil {
			t.Fatal(err)
		}
		closeServer := sync.OnceFunc(func() {
			if err := srv.Shutdown(context.Background()); err != nil {
				t.Error(err)
			}
			closeSource()
		})
		t.Cleanup(closeServer)
		return srv, d.Log, closeServer
	}
	srv, log, closeFirst := open()
	orch := orchestrator.NewOrchestrator(log, st, nil)
	credentials := make(map[string][]byte)
	for _, customer := range []string{tenant, neighbor} {
		if err := orch.RegisterTenant(ctx, customer, "Migration test", "register"); err != nil {
			t.Fatal(err)
		}
		_, bearer, err := orch.CreateAPIToken(ctx, customer, "migration-operator", []string{"certs:read", "certs:issue"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { secret.Wipe(bearer) })
		credentials[customer] = bearer
	}

	asset := store.CryptoAsset{TenantID: tenant, Kind: "tls-endpoint", Location: "edge.example.test:443", Protocol: "TLSv1.2", Strength: "acceptable"}
	asset.ID = store.StableCryptoAssetID(tenant, asset.Signature())
	// The running relay and scanner produce these two read-model inputs. The
	// package check starts at their admitted history and exercises a real start.
	record := func(kind string, body any) {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		seen, err := log.Append(ctx, events.Event{TenantID: tenant, Type: kind, Data: raw})
		if err != nil {
			t.Fatal(err)
		}
		if err := projections.New(st, projections.WithCanonicalEventSource(log)).Apply(ctx, seen); err != nil {
			t.Fatal(err)
		}
	}
	record(projections.EventCBOMAssetObserved, projections.CBOMAssetObserved{ID: asset.ID, Kind: asset.Kind, Location: asset.Location, Protocol: asset.Protocol, Strength: asset.Strength})
	const relayName = "migration-relay"
	relayID := sshtrustrollout.EnrolledAgentID(tenant, relayName)
	record(projections.EventAgentHeartbeat, projections.AgentHeartbeat{
		ID: relayID, Agent: relayName, Roles: []string{"network"}, Version: "1", Status: "active",
	})
	configJSON, err := json.Marshal(map[string]string{"vantage": "network", "endpoint": "https://edge.example.test:19080",
		"secret_name": "edge", "verify_address": asset.Location, "verify_server_name": "edge.example.test", "required_agent_id": relayID})
	if err != nil {
		t.Fatal(err)
	}
	target, err := orch.UpsertDeploymentTarget(ctx, tenant, store.DeploymentTarget{Name: "edge", Type: "envoy", Config: configJSON})
	if err != nil {
		t.Fatal(err)
	}
	call := func(customer, method, path string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, method, path, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+string(credentials[customer]))
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Idempotency-Key", "start-migration")
		}
		response := httptest.NewRecorder()
		srv.Handler().ServeHTTP(response, req)
		return response
	}
	const path = "/api/v1/pqc/migrations"
	request, err := json.Marshal(pqcmigration.APIRequest{AssetIDs: []string{asset.ID}, TargetAlgorithm: "ML-DSA-65", Protocol: "acme",
		TLSBindings: []pqcmigration.APITLSBinding{{AssetID: asset.ID, TargetID: target.ID, Desired: connector.TLSPosture{MinimumVersion: "TLSv1.3", KeyExchangeGroups: []string{pqcmigration.HybridTLSGroup, "X25519"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	response := call(tenant, http.MethodPost, path, request)
	var started pqcmigration.Response
	if response.Code != http.StatusAccepted || json.Unmarshal(response.Body.Bytes(), &started) != nil || started.RunID == "" || started.TLSFindingsQueued != 1 {
		t.Fatalf("start one migration: %d %s", response.Code, response.Body)
	}
	closeFirst()
	st = openDatabase()
	source = source.WithStore(st)
	srv, _, _ = open()
	progress := call(tenant, http.MethodGet, path+"/"+started.RunID, nil)
	var got pqcmigration.RunProgressResponse
	if progress.Code != http.StatusOK || json.Unmarshal(progress.Body.Bytes(), &got) != nil || got.RunID != started.RunID ||
		got.Queued != 1 || got.Total != 1 || len(got.Findings) != 1 || got.Findings[0].AssetID != asset.ID {
		t.Fatalf("reopened run: %d %s", progress.Code, progress.Body)
	}
	if other := call(neighbor, http.MethodGet, path+"/"+started.RunID, nil); other.Code != http.StatusNotFound {
		t.Fatalf("neighbor read: %d %s", other.Code, other.Body)
	}
}
