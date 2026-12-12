// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// An accepted PATCH can precede visible revocation. The durable delivery may
// finish only after the configured account returns the same certificate and reason.
func TestServedAtlasRevocationWaitsForAccountReadback(t *testing.T) {
	dir := t.TempDir()
	pair, err := mtls.GenerateSignerPeerMaterial(dir, "localhost", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	tlsListener, err := mtls.MutualTLSServerListenerFromFiles(listener, pair.Signer.CertFile, pair.Signer.KeyFile, pair.Signer.PeerCAFile)
	if err != nil {
		t.Fatal(err)
	}
	var selected atomic.Pointer[store.Certificate]
	var changes atomic.Int32
	var confirmed atomic.Bool
	const reason = "superseded"
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v2/login", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Key    string `json:"api_key"`
			Secret string `json:"api_secret"`
		}
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || json.NewDecoder(r.Body).Decode(&body) != nil || body.Key != t.Name()+"-id" || body.Secret != t.Name()+"-credential" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": t.Name() + "-session"})
	})
	mux.HandleFunc("/v2/certificates/{serial}", func(w http.ResponseWriter, r *http.Request) {
		cert := selected.Load()
		if cert == nil || !strings.EqualFold(r.PathValue("serial"), cert.Serial) || r.Header.Get("Authorization") != "Bearer "+t.Name()+"-session" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.Method {
		case http.MethodPatch:
			var body struct {
				Reason string `json:"revocation_reason"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.Reason != reason {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			changes.Add(1)
			w.WriteHeader(http.StatusNoContent)
		case http.MethodGet:
			leaf := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.CertificateDER}))
			record := map[string]any{"certificate": leaf, "status": "ISSUED"}
			if confirmed.Load() {
				record["status"] = "REVOKED"
				record["revocation_information"] = map[string]any{"time": time.Now().Unix(), "reason": reason}
			}
			_ = json.NewEncoder(w).Encode(record)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(tlsListener) }()
	defer func() {
		_ = srv.Close()
		if err := <-done; err != nil && err != http.ErrServerClosed {
			t.Error(err)
		}
	}()
	credential := func(suffix string) string {
		path := filepath.Join(dir, suffix)
		if err := os.WriteFile(path, []byte(t.Name()+"-"+suffix), 0600); err != nil {
			t.Fatal(err)
		}
		return "file:" + path
	}
	native := config.ExternalCAConfig{ID: "regional-atlas", Type: "globalsign", Name: "Regional Atlas", TenantID: servedTestTenant, AtlasV2: true, Endpoint: "https://" + listener.Addr().String(), APIKeyRef: credential("id"), APISecretRef: credential("credential"), Network: config.ExternalCANetworkConfig{AllowPrivateEndpoint: true, PrivateEgressCIDRs: []string{"127.0.0.1/32"}, RootCAFile: pair.ControlPlane.PeerCAFile, ClientCertFile: pair.ControlPlane.CertFile, ClientKeyFile: pair.ControlPlane.KeyFile, ServerName: "localhost"}}
	legacy := native
	legacy.ID = "header-gateway"
	legacy.AtlasV2 = false
	confirmNativeRevocationReadback(t, native, legacy, &selected, &changes, &confirmed, reason)
}

func confirmNativeRevocationReadback(t *testing.T, native, legacy config.ExternalCAConfig, selected *atomic.Pointer[store.Certificate], changes *atomic.Int32, confirmed *atomic.Bool, reason string) {
	t.Helper()
	bindings, err := externalCAsFromConfig(t.Context(), []config.ExternalCAConfig{native, legacy}, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	h, token, _ := servedPublicBrokerRevocationFixture(t, func(d *Deps) { d.ExternalCAs = bindings })
	reader := seedScopedToken(t, h.store, h.tenant, "issuers:read")
	listStatus, listBody := secretsReq(t, h, http.MethodGet, "/api/v1/external-cas", reader, nil)
	var accounts struct {
		Items []api.ExternalCA `json:"items"`
	}
	if listStatus != http.StatusOK || json.Unmarshal(listBody, &accounts) != nil {
		t.Fatalf("account catalog: HTTP %d", listStatus)
	}
	advertised := map[string]bool{}
	for _, account := range accounts.Items {
		advertised[account.ID] = account.RevokesManagedCertificates
	}
	legacyRevokes, listed := advertised[legacy.ID]
	if !listed || legacyRevokes || !advertised[native.ID] {
		t.Fatalf("account catalog advertised %v", advertised)
	}
	dispatcher := h.srv.obHandler.(*issuanceDispatcher)
	if dispatcher.externalCAs.byID[legacy.ID].canRevoke() || !dispatcher.externalCAs.byID[native.ID].canRevoke() {
		t.Fatal("revocation capability differs from the configured account protocol")
	}
	harness := &issuanceDispatcherHarness{store: h.store, log: h.log, orch: h.srv.orch, outbox: h.srv.outbox, handler: dispatcher, tenant: h.tenant}
	owner, err := h.srv.orch.CreateOwner(t.Context(), h.tenant, "service", native.Name+" readback", "")
	if err != nil {
		t.Fatal(err)
	}
	cert := recordRevocationTestLeaf(t, harness, owner.ID, native.Type+".example.test", native.ID, native.ID+"-selected", "")
	selected.Store(&cert)
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/certificates/bulk-revoke", token, native.ID+"-revoke", map[string]any{"certificate_ids": []string{cert.ID}, "reason": reason})
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"total_queued":1`)) {
		t.Fatalf("queue HTTP %d %s", status, body)
	}
	row := pendingOutboxByDestination(t, harness, "revocation.publish")
	msg := orchestrator.Message{ID: row.ID, TenantID: h.tenant, Destination: row.Destination, Payload: row.Payload, IdempotencyKey: row.IdempotencyKey}
	if err := dispatcher.Deliver(t.Context(), msg); err == nil || changes.Load() != 1 {
		t.Fatalf("accepted request without confirmation: changes=%d, delivery=%v", changes.Load(), err)
	}
	current, err := h.store.GetCertificate(t.Context(), h.tenant, cert.ID)
	if err != nil || current.Status == "revoked" {
		t.Fatalf("unconfirmed inventory: %s, %v", current.Status, err)
	}
	confirmed.Store(true)
	for range 2 {
		if err := dispatcher.Deliver(t.Context(), msg); err != nil {
			t.Fatal(err)
		}
	}
	current, err = h.store.GetCertificate(t.Context(), h.tenant, cert.ID)
	if err != nil || current.Status != "revoked" || current.RevocationReason != reason || changes.Load() != 1 {
		t.Fatalf("confirmed inventory: %s/%s, updates=%d, %v", current.Status, current.RevocationReason, changes.Load(), err)
	}
}
