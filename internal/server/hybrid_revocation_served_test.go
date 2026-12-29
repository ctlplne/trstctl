// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/pqcruntime"
	"trstctl.com/trstctl/internal/protocols/spiffe/workloadpb"
)

// With hybrid_svids a workload gets two certificates for one identity: a classical one and one with
// an ML-DSA key. The identity leaks and is revoked.
func TestServedHybridSecondCertificateEndsWithTheIdentity(t *testing.T) {
	dir, err := os.MkdirTemp("", "trstctl-hybrid-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "s.sock")
	h := newOperatingServedHarness(t, config.Protocols{SPIFFE: config.SPIFFEProtocol{Enabled: true, TenantID: servedTestTenant,
		TrustDomain: "served.test", SocketPath: socket, ServeLocalWorkloads: true, HybridSVIDs: true}}, func(d *Deps) {
		d.LicensedSPIFFESVIDFactory = pqcruntime.NewSPIFFEHybridSVIDIssuer
		d.PublicationBaseURL = "http://pki.example.test"
	})
	serving, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); h.srv.RunSPIFFE(serving) }()
	t.Cleanup(func() { cancel(); <-done })
	waitForSocket(t, socket, 5*time.Second)
	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	ctx, stop := context.WithTimeout(metadata.NewOutgoingContext(context.Background(), metadata.Pairs(spiffeSecurityHeader())), 20*time.Second)
	defer stop()
	stream, err := workloadpb.NewSpiffeWorkloadAPIClient(conn).FetchX509SVID(ctx, &workloadpb.X509SVIDRequest{})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := stream.Recv()
	if err != nil || len(resp.GetSvids()) != 2 {
		t.Fatalf("setup: %d identities, %v; want the pair", len(resp.GetSvids()), err)
	}
	spiffeID := resp.GetSvids()[0].GetSpiffeId()
	serials := map[string]string{}
	for _, svid := range resp.GetSvids() {
		info, err := certinfo.InspectDER(svid.GetX509Svid())
		if err != nil {
			t.Fatal(err)
		}
		serials[svid.GetHint()] = info.SerialNumber
		if len(info.CRLDistributionPoints) == 0 {
			t.Errorf("the certificate %q names no revocation list", svid.GetHint())
		}
	}
	token := seedScopedToken(t, h.store, h.tenant, "certs:read", "certs:revoke")
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/workloads/identities/revoke", token, "hybrid-revoke",
		map[string]any{"spiffe_id": spiffeID, "reason": "keyCompromise"})
	if status != http.StatusOK {
		t.Fatalf("revoke: %d %s", status, body)
	}
	code, der := secretsReq(t, h, http.MethodGet, "/crl/"+h.tenant+"/spiffe.crl", "", nil)
	if code != http.StatusOK {
		t.Fatalf("list: %d", code)
	}
	crl, err := crypto.ParseCRL(der, h.srv.spiffeRevoc.caCertDER)
	if err != nil {
		t.Fatal(err)
	}
	for hint, serial := range serials {
		if !slices.Contains(crl.RevokedSerials, serial) {
			t.Errorf("the certificate %q (serial %s) of the revoked identity is on no list and in no record", hint, serial)
		}
	}
}
