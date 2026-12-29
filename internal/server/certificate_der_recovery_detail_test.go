// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/store"
)

func TestCertificateRecoveryUsesFixedEndpointFailureDetail(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	_, _, outcome, detail, err := derFromEndpoint(t.Context(), store.Certificate{DeploymentLocation: address},
		api.CertificateDERRecoveryRequest{AllowPrivateEndpoint: true, PrivateEgressCIDRs: []string{"127.0.0.1/32"}}, []string{"127.0.0.1/32"})
	if err != nil || outcome != derUnreachable || detail != "the endpoint could not be reached for certificate recovery" ||
		strings.Contains(detail, address) {
		t.Fatalf("endpoint failure outcome=%q detail=%q err=%v", outcome, detail, err)
	}
}

// A private address that no allowance covers is reported as such, so that the caller can
// be asked about exactly that address. Nothing is sent to it.
func TestCertificateRecoveryNamesTheRefusedPrivateAddress(t *testing.T) {
	_, _, _, _, err := derFromEndpoint(t.Context(), store.Certificate{DeploymentLocation: "10.255.255.1:443"},
		api.CertificateDERRecoveryRequest{}, nil)
	if refused := privateRefusal(err); refused == nil || refused.Host != "10.255.255.1" {
		t.Fatalf("private endpoint: %v", err)
	}
	// Loopback and metadata addresses are refused without an offer.
	for _, address := range []string{"127.0.0.1:443", "169.254.169.254:80"} {
		_, _, outcome, _, err := derFromEndpoint(t.Context(), store.Certificate{DeploymentLocation: address}, api.CertificateDERRecoveryRequest{}, nil)
		if err != nil || outcome != derUnreachable {
			t.Fatalf("%s: outcome %q, %v", address, outcome, err)
		}
	}
}
