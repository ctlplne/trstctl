// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/observ"
)

// F15: the system page shows how each connection of the control plane is protected and when
// the certificate a browser gets ends, without an address or a file name.
func TestSystemConnectionsSayHowEachIsProtected(t *testing.T) {
	served, err := mtls.SelfSignedServerCert([]string{"localhost"}, 90*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{serverTLS: config.TLS{Mode: config.TLSInternal}}
	s.servingWith(served)
	links := map[string]api.SystemConnection{}
	for _, link := range s.connections() {
		links[link.Name] = link
	}
	web := links[api.ConnectionAPI]
	if web.Protection != api.ProtectionTLS || web.CertificateSource != api.CertificateBuiltIn || web.MinimumVersion != "1.3" ||
		web.CertificateExpiresAt == nil || time.Until(*web.CertificateExpiresAt) < 80*24*time.Hour || web.Issuer == "" {
		t.Errorf("web and API connection = %+v", web)
	}
	// No signer and no agent channel: neither is claimed as protected.
	if links[api.ConnectionAgents].Protection != api.ProtectionOff || links[api.ConnectionSigner].Protection != api.ProtectionOff {
		t.Errorf("agents = %+v, signer = %+v", links[api.ConnectionAgents], links[api.ConnectionSigner])
	}

	plain := &Server{serverTLS: config.TLS{Mode: config.TLSDisabled}}
	if got := plain.apiConnection(); got.Protection != api.ProtectionNone || got.CertificateExpiresAt != nil {
		t.Errorf("plaintext listener = %+v", got)
	}

	// A signer over the network is mutual TLS; its public files give both ends.
	file := filepath.Join(t.TempDir(), "peer.pem")
	if err := os.WriteFile(file, served.TrustPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	end, name := certificateFileEnd(file)
	if end == nil || name == "" {
		t.Fatalf("certificate file end = %v %q", end, name)
	}
	if files := signerPeerFiles(config.Signer{Mode: config.SignerChild}); files != (SignerPeerFiles{}) {
		t.Errorf("a child signer has peer files: %+v", files)
	}
}

// F41: in a follower region the system page shows whether the copy from the other region
// keeps up, beside the other services the control plane needs.
func TestSystemReadoutShowsTheRegionCopy(t *testing.T) {
	s := &Server{readiness: observ.NewReadiness(observ.NewTracer(nil), observ.Check{Name: "federation_import", Probe: func(context.Context) error {
		return errors.New("42 events behind")
	}})}
	got := s.systemReadout(context.Background()).Dependencies
	if len(got) != 1 || got[0].Name != "federation_import" || got[0].Ready {
		t.Fatalf("dependencies = %+v, want the region copy, not ready", got)
	}
}
