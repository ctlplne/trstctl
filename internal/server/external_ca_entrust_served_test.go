// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/store"
)

func TestServedEntrustGatewayRevocationWaitsForAccountReadback(t *testing.T) {
	pair, err := mtls.GenerateSignerPeerMaterial(t.TempDir(), "localhost", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	secure, err := mtls.MutualTLSServerListenerFromFiles(listener, pair.Signer.CertFile, pair.Signer.KeyFile, pair.Signer.PeerCAFile)
	if err != nil {
		t.Fatal(err)
	}
	var selected atomic.Pointer[store.Certificate]
	var changes atomic.Int32
	var confirmed atomic.Bool
	const reason = "superseded"
	mux := http.NewServeMux()
	const path = "/v1/certificate-authorities/CA1/certificates/{serial}"
	lookup := func(r *http.Request) *store.Certificate {
		cert := selected.Load()
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || cert == nil || !strings.EqualFold(r.PathValue("serial"), cert.Serial) {
			return nil
		}
		return cert
	}
	mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
		cert := lookup(r)
		if cert == nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		record := map[string]any{"certificateData": cert.CertificateDER, "serialNumber": cert.Serial, "status": "normal"}
		if confirmed.Load() {
			record["status"] = "revoked"
			record["revocationInfo"] = map[string]string{"reason": reason}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"certificate": record})
	})
	mux.HandleFunc("POST "+path+"/actions", func(w http.ResponseWriter, r *http.Request) {
		if lookup(r) == nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var input struct {
			Action struct {
				Type                             string
				Reason                           string
				SucceedIfAlreadyInRequestedState bool
			}
		}
		if json.NewDecoder(r.Body).Decode(&input) != nil || input.Action.Type != "RevokeAction" || input.Action.Reason != reason || !input.Action.SucceedIfAlreadyInRequestedState {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		changes.Add(1)
		w.WriteHeader(http.StatusAccepted)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(secure) }()
	defer func() {
		_ = srv.Close()
		if err := <-done; err != nil && err != http.ErrServerClosed {
			t.Error(err)
		}
	}()
	native := config.ExternalCAConfig{ID: "entrust-gateway", Type: "entrust", Name: "Entrust CA gateway", TenantID: servedTestTenant, CAID: "CA1", ProfileID: "tls", EntrustGatewayV1: true, Endpoint: "https://" + listener.Addr().String(), Network: config.ExternalCANetworkConfig{AllowPrivateEndpoint: true, PrivateEgressCIDRs: []string{"127.0.0.1/32"}, RootCAFile: pair.ControlPlane.PeerCAFile, ClientCertFile: pair.ControlPlane.CertFile, ClientKeyFile: pair.ControlPlane.KeyFile, ServerName: "localhost"}}
	legacy := native
	legacy.ID = "custom-entrust"
	legacy.EntrustGatewayV1 = false
	confirmNativeRevocationReadback(t, native, legacy, &selected, &changes, &confirmed, reason)
}
