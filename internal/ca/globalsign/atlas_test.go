// SPDX-License-Identifier: BUSL-1.1
package globalsign_test

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/ca/globalsign"
	boundaryca "trstctl.com/trstctl/internal/crypto/ca"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

// The published Atlas protocol returns an empty 201 with Location. The
// certificate becomes available separately and its CA chain has its own URL.
func TestAtlasV2OrderAndPublicChain(t *testing.T) {
	authority, err := boundaryca.NewAuthority("Atlas test root")
	if err != nil {
		t.Fatal(err)
	}
	defer authority.Destroy()
	const name = "payments.example.test"
	var chain []string
	var serial string
	var reads, orders, logins, changes int
	var mu sync.Mutex
	var revokedReason string
	var accountDefault, overlong bool
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v2/login", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var fields map[string]string
		if r.Header.Get("Content-Type") != "application/json;charset=utf-8" || json.NewDecoder(r.Body).Decode(&fields) != nil || fields["api_key"] != t.Name()+"-id" || fields["api_secret"] != t.Name()+"-secret" || r.Header.Get("Authorization") != "" {
			http.Error(w, "login contract", http.StatusBadRequest)
			return
		}
		logins++
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": t.Name() + "-session"})
	})
	mux.HandleFunc("POST /v2/certificates", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+t.Name()+"-session" || r.Header.Get("ApiSecret") != "" || r.Header.Get("ApiKey") != "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var order struct {
			PublicKey string `json:"public_key"`
			Subject   struct {
				CN string `json:"common_name"`
			} `json:"subject_dn"`
			SAN struct {
				DNS []string `json:"dns_names"`
			} `json:"san"`
			Validity struct {
				Start int64 `json:"not_before"`
				End   int64 `json:"not_after"`
			} `json:"validity"`
		}
		if r.Header.Get("Content-Type") != "application/json;charset=utf-8" || json.NewDecoder(r.Body).Decode(&order) != nil || order.Subject.CN != name || len(order.SAN.DNS) != 2 || order.SAN.DNS[1] != "www."+name || ((!accountDefault && order.Validity.End-order.Validity.Start != 86400) || (accountDefault && order.Validity.End != 0)) {
			http.Error(w, "order contract", http.StatusBadRequest)
			return
		}
		block, _ := pem.Decode([]byte(order.PublicKey))
		if block == nil || block.Type != "CERTIFICATE REQUEST" {
			http.Error(w, "public request", http.StatusBadRequest)
			return
		}
		expiry := time.Unix(order.Validity.End, 0)
		if accountDefault {
			expiry = time.Now().Add(24 * time.Hour)
		}
		if overlong {
			expiry = expiry.Add(time.Hour)
		}
		issued, err := authority.IssueFromCSR(block.Bytes, time.Until(expiry))
		if err != nil {
			t.Error(err)
			w.WriteHeader(500)
			return
		}
		chain = splitPEMBlocks(issued.CertificatePEM)
		info, err := certinfo.Inspect(issued.CertificatePEM)
		if err != nil {
			t.Error(err)
			w.WriteHeader(500)
			return
		}
		serial = info.SerialNumber
		orders++
		w.Header().Set("Location", "/v2/certificates/"+strings.ToUpper(serial))
		w.WriteHeader(http.StatusCreated)
	})
	mux.HandleFunc("GET /v2/certificates/{serial}", func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(serial, r.PathValue("serial")) || serial == "" || r.Header.Get("Authorization") != "Bearer "+t.Name()+"-session" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		reads++
		if reads == 1 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if revokedReason != "" {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "REVOKED", "certificate": chain[0], "revocation_information": map[string]any{"reason": revokedReason, "time": time.Now().Unix()}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ISSUED", "certificate": chain[0]})
	})
	mux.HandleFunc("PATCH /v2/certificates/{serial}", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Reason string `json:"revocation_reason"`
		}
		if !strings.EqualFold(serial, r.PathValue("serial")) || r.Header.Get("Authorization") != "Bearer "+t.Name()+"-session" || r.Header.Get("Content-Type") != "application/json;charset=utf-8" || json.NewDecoder(r.Body).Decode(&body) != nil || body.Reason != "superseded" {
			http.Error(w, "revocation contract", http.StatusBadRequest)
			return
		}
		changes++
		revokedReason = body.Reason
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /v2/trustchain", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+t.Name()+"-session" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(chain[1:])
	})
	pair, err := mtls.GenerateSignerPeerMaterial(t.TempDir(), "localhost", time.Hour)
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
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { mu.Lock(); defer mu.Unlock(); mux.ServeHTTP(w, r) }), ReadHeaderTimeout: 5 * time.Second}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(tlsListener) }()
	defer func() {
		_ = srv.Close()
		if err := <-served; err != nil && err != http.ErrServerClosed {
			t.Error(err)
		}
	}()
	identity, err := mtls.LoadAgentIdentity("atlas-test-client", pair.ControlPlane.KeyFile, pair.ControlPlane.CertFile)
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Destroy()
	roots, err := os.ReadFile(pair.ControlPlane.PeerCAFile)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := mtls.AgentHTTPTransport(identity, roots, "localhost", nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := globalsign.Config{Name: "atlas", AtlasV2: true, BaseURL: "https://" + listener.Addr().String(), APIKey: []byte(t.Name() + "-id"), APISecret: []byte(t.Name() + "-secret")}
	p := globalsign.New(cfg, globalsign.WithHTTPClient(&http.Client{Transport: transport, Timeout: 5 * time.Second}), globalsign.WithPollInterval(time.Millisecond))
	defer p.Destroy()
	got, err := p.Issue(context.Background(), ca.IssueRequest{DNSNames: []string{name, "www." + name}, CSR: globalsignCSR(t, name, []string{name, "www." + name}), TTL: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(chain) != 2 || got.Serial != serial || string(got.CertificatePEM) != strings.Join(chain, "") || logins != 1 || orders != 1 || reads != 2 {
		mu.Unlock()
		t.Fatalf("unexpected receipt: %d logins, %d orders, %d reads", logins, orders, reads)
	}
	mu.Unlock()
	request := ca.RevokeRequest{Serial: got.Serial, CertificatePEM: got.CertificatePEM, ReasonCode: 4}
	wrong := request
	wrong.ReasonCode = 2
	if err := p.Revoke(t.Context(), wrong); err == nil {
		t.Fatal("Atlas accepted an unsupported revocation reason")
	}
	wrong = request
	wrong.CertificatePEM = nil
	if err := p.Revoke(t.Context(), wrong); err == nil {
		t.Fatal("Atlas accepted a serial without the inventory certificate")
	}
	for range 2 {
		if err := p.Revoke(t.Context(), request); err != nil {
			t.Fatal(err)
		}
	}
	wrong = request
	wrong.ReasonCode = 1
	if err := p.Revoke(t.Context(), wrong); err == nil {
		t.Fatal("Atlas confirmed a different reason for the earlier revocation")
	}
	mu.Lock()
	if changes != 1 || revokedReason != "superseded" || reads != 6 || logins != 4 {
		mu.Unlock()
		t.Fatalf("after delivery, replay and different reason: %d upstream changes, %d reads, %d logins, reason %s", changes, reads, logins, revokedReason)
	}

	mu.Unlock()
	runOrder := func(ttl time.Duration, requested, submitted []string) error {
		_, err := p.Issue(t.Context(), ca.IssueRequest{DNSNames: requested, CSR: globalsignCSR(t, submitted[0], submitted), TTL: ttl})
		return err
	}
	names := []string{name, "www." + name}
	mu.Lock()
	revokedReason = ""
	accountDefault = true
	mu.Unlock()
	if err := runOrder(0, names, names); err != nil {
		t.Fatalf("account default lifetime: %v", err)
	}
	mu.Lock()
	accountDefault = false
	mu.Unlock()
	if err := runOrder(24*time.Hour, names, []string{name}); err == nil || !strings.Contains(err.Error(), "requested DNS names") {
		t.Fatalf("missing requested DNS name: %v", err)
	}
	mu.Lock()
	overlong = true
	mu.Unlock()
	if err := runOrder(24*time.Hour, names, names); err == nil || !strings.Contains(err.Error(), "requested lifetime") {
		t.Fatalf("overlong certificate: %v", err)
	}

}
