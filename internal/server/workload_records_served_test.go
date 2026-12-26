// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	grpcstatus "google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// An identity that a host agent handed out is on record, a person can revoke
// and hold it, and the agent is told to stop serving it.
func TestServedWorkloadIdentityIsRecordedRevokedHeldAndReleased(t *testing.T) {
	const (
		observed = "unix:uid:1000"
		spiffeID = "spiffe://served.test/orders"
		origin   = "http://pki.example.test"
	)
	ctx := context.Background()
	h := newAgentChannelHarnessWithProtocols(t, config.Protocols{SPIFFE: config.SPIFFEProtocol{
		Enabled: true, TenantID: servedTestTenant, TrustDomain: "served.test",
		SocketPath: filepath.Join(t.TempDir(), "cp.sock"), X509SVIDTTL: "2h",
		Entries: []config.SPIFFEEntry{
			{SPIFFEID: spiffeID, Selectors: []string{observed}, Agent: "job-agent-1", X509TTL: "5m"},
		},
	}}, func(d *Deps) { d.PublicationBaseURL = origin })
	token := seedScopedToken(t, h.store, h.tenant, "certs:read", "certs:revoke")

	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	fetch := func() (*transport.FetchWorkloadSVIDResponse, error) {
		return h.client.FetchWorkloadSVID(ctx, &transport.FetchWorkloadSVIDRequest{
			PublicKeyDER: key.Public().DER, Selectors: []string{"unix", observed},
		})
	}
	beat := func(applied string) *transport.WorkloadEntries {
		resp, err := h.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: "job-agent-1", Version: "test", Status: "active",
			WorkloadEntries: &transport.WorkloadEntriesReport{Applied: applied}})
		if err != nil {
			t.Fatal(err)
		}
		return resp.Workload
	}
	list := func() api.WorkloadIdentity {
		status, raw := secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/workloads/identities", token, nil)
		var out struct {
			Items []api.WorkloadIdentity `json:"items"`
		}
		if status != http.StatusOK || json.Unmarshal(raw, &out) != nil || len(out.Items) != 1 {
			t.Fatalf("list = %d %s", status, raw)
		}
		return out.Items[0]
	}

	first := beat("")
	if first == nil || len(first.Entries) != 1 || first.Entries[0].SPIFFEID != spiffeID {
		t.Fatalf("entries for the host = %+v", first)
	}
	if got := beat(first.Digest); got != nil {
		t.Fatalf("an agent that has the current entries was sent %+v", got)
	}
	// Two certificates of one identity on one host make one row.
	var serials []string
	for range 2 {
		resp, err := fetch()
		if err != nil {
			t.Fatal(err)
		}
		info, err := certinfo.Inspect(resp.X509SVIDs[0].CertChainDER[0])
		if err != nil {
			t.Fatal(err)
		}
		if life := info.NotAfter.Sub(time.Now()); life > 5*time.Minute || life < 4*time.Minute {
			t.Fatalf("lifetime = %v, want the entry's 5m", life)
		}
		serials = append(serials, info.SerialNumber)
	}
	item := list()
	if item.SPIFFEID != spiffeID || item.Host != "job-agent-1" || len(item.Certificates) != 2 || item.Held ||
		item.LifetimeSeconds != 300 || item.HostTookChangeAt == nil || !item.HostUpToDate {
		t.Fatalf("record = %+v", item)
	}

	status, raw := secretsReq(t, h.servedHarness, http.MethodPost, "/api/v1/workloads/identities/revocation-preview", token,
		map[string]any{"spiffe_id": spiffeID})
	var plan api.WorkloadRevocationPlan
	if status != http.StatusOK || json.Unmarshal(raw, &plan) != nil || len(plan.Certificates) != 2 || len(plan.Consequences) == 0 || list().Held {
		t.Fatalf("preview = %d %s", status, raw)
	}
	status, raw = secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/workloads/identities/revoke", token, "revoke-orders",
		map[string]any{"spiffe_id": spiffeID, "reason": "keyCompromise"})
	if status != http.StatusOK {
		t.Fatalf("revoke = %d %s", status, raw)
	}
	code, der := secretsReq(t, h.servedHarness, http.MethodGet, "/crl/"+h.tenant+"/spiffe.crl", "", nil)
	if code != http.StatusOK {
		t.Fatalf("Workload API list: HTTP %d", code)
	}
	list1, err := crypto.ParseCRL(der, h.srv.spiffeRevoc.caCertDER)
	if err != nil {
		t.Fatal(err)
	}
	for _, serial := range serials {
		if !slices.Contains(list1.RevokedSerials, serial) {
			t.Fatalf("revoked serials %v miss %s", list1.RevokedSerials, serial)
		}
	}
	if _, err := fetch(); grpcstatus.Code(err) != codes.PermissionDenied {
		t.Fatalf("a held identity was issued: %v", err)
	}
	after := beat(first.Digest)
	if after == nil || len(after.Entries) != 0 || after.Digest == first.Digest {
		t.Fatalf("entries after revocation = %+v", after)
	}
	if list().HostUpToDate {
		t.Fatal("the host is shown as up to date before it reported the change")
	}
	beat(after.Digest)
	if item = list(); !item.HostUpToDate || !item.Held || item.Reason != "keyCompromise" || item.HeldBy == "" {
		t.Fatalf("record after the host took the change = %+v", item)
	}

	status, raw = secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/workloads/identities/release", token, "release-orders",
		map[string]any{"spiffe_id": spiffeID, "reason": "key replaced"})
	if status != http.StatusNoContent {
		t.Fatalf("release = %d %s", status, raw)
	}
	released := beat(after.Digest)
	if released == nil || len(released.Entries) != 1 || released.Entries[0].Digest == first.Entries[0].Digest {
		t.Fatalf("entries after release = %+v", released)
	}
	if _, err := fetch(); err != nil {
		t.Fatalf("a released identity: %v", err)
	}
}
