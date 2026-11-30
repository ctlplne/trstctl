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
