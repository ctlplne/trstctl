// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
)

// Observe only the EST address reported by the real startup path. The
// actual port cannot be inferred from the requested ephemeral address.
type estListenerNotice chan string

func (n estListenerNotice) Write(p []byte) (int, error) {
	var entry struct {
		Msg  string
		Addr string
	}
	if json.Unmarshal(p, &entry) == nil && strings.HasPrefix(entry.Msg, "served EST mutual-TLS listener mounted") {
		select {
		case n <- entry.Addr:
		default:
		}
	}
	return len(p), nil
}

func TestServedESTListenerIndependentOfAgentChannel(t *testing.T) {
	const bind = "127.0.0.1:0"
	settings := config.TLS{Mode: config.TLSInternal, InternalStateFile: filepath.Join(t.TempDir(), "control.pem")}
	notice := make(estListenerNotice, 2)
	h := newOperatingServedHarness(t, config.Protocols{EST: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant}}, func(d *Deps) {
		d.EnableAgentChannel = false
		d.ESTMTLSAddr = bind
		d.ServerTLS = settings
		d.Logger = slog.New(slog.NewJSONHandler(notice, nil))
	})
	if got := h.srv.ESTMTLSAddr(); got != bind {
		t.Fatalf("dedicated renewal address = %q, want %q with agent service disabled", got, bind)
	}
	if h.srv.serverTLS.InternalStateFile != settings.InternalStateFile || h.srv.serverTLS.Mode != settings.Mode {
		t.Fatal("renewal lost the configured control-plane TLS identity")
	}
	sc, err := controlPlaneServerCert(settings)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	go func() { defer close(stopped); h.srv.RunESTMTLS(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-stopped:
		case <-time.After(10 * time.Second):
			t.Error("EST listener did not stop")
		}
	})
	var address string
	select {
	case address = <-notice:
	case <-stopped:
		t.Fatal("dedicated listener exited at startup")
	case <-time.After(10 * time.Second):
		t.Fatal("dedicated listener never reported its bound port")
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || host != "127.0.0.1" || port == "0" || port == "" {
		t.Fatalf("reported address %q: %v", address, err)
	}
	main := httptest.NewTLSServer(h.srv.Handler())
	t.Cleanup(main.Close)
	scope := &estMTLSScope{h: h, main: main, token: seedAPIToken(t, h.store, h.tenant), sc: sc, base: "https://" + address + "/.well-known/est/"}
	leaf := scope.enroll(t, "standalone.devices.example.test")
	renewed := estEnroll(t, leaf.client, scope.base+"simplereenroll", "", renewalCSR(t, leaf), http.StatusOK)
	if bytes.Equal(renewed, leaf.der) {
		t.Fatal("expected a new leaf through the configured listener")
	}
}

func TestServedESTDisabledDoesNotOpenRenewalListener(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.EnableAgentChannel = false
		d.ESTMTLSAddr = "127.0.0.1:0"
	})
	if got := h.srv.ESTMTLSAddr(); got != "" {
		t.Fatalf("disabled EST exposed %q", got)
	}
}
