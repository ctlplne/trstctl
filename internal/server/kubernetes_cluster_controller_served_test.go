// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

// A cluster is reported only by the controller agent that first reported it.
// Another enrolled agent of the same tenant cannot verify its rollouts, rewrite
// its posture or provenance, read its desired bundles, or claim a second
// cluster; after the controller is offboarded a different agent takes over.
func TestServedKubernetesClusterReportsAreBoundToTheirControllerAgent(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withAgentChannel)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	channelCtx, cancelChannel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); h.srv.serveAgentChannel(channelCtx, ln) }()
	t.Cleanup(func() { cancelChannel(); <-done })
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	dial := func(name string) (*transport.AgentClient, string) {
		agent := enrollAgent(t, h, name, "agent.trstctl.local")
		creds, err := agent.Credentials()
		if err != nil {
			t.Fatal(err)
		}
		conn, err := transport.Dial(ln.Addr().String(), creds)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		heartbeatEnrolledAgent(t, h, agent)
		return transport.NewAgentClient(conn), agentRowID(h.tenant, name)
	}
	clientA, idA := dial("k8s-bind-a")
	clientB, _ := dial("k8s-bind-b")
	clientC, idC := dial("k8s-bind-c")
	c1, c2 := "sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("2", 64)
	fpA, fpB := strings.Repeat("a", 64), strings.Repeat("b", 64)

	report := func(client *transport.AgentClient, cluster, fingerprint string, bundles ...transport.KubernetesPostureResource) (*transport.KubernetesPostureResponse, error) {
		t.Helper()
		if bundles == nil {
			bundles = []transport.KubernetesPostureResource{}
		}
		return client.ReportKubernetesPosture(ctx, &transport.KubernetesPostureRequest{
			ReportID: uuid.NewString(), ClusterID: cluster, ReconcileIntervalSeconds: 30,
			CertificateSigning: transport.KubernetesPostureSection{Complete: true, Resources: []transport.KubernetesPostureResource{}},
			CertificateRequests: &transport.KubernetesPostureSection{Complete: true, Resources: []transport.KubernetesPostureResource{{
				Namespace: "payments", Name: "web", UID: "req-" + fingerprint[:4], ResourceVersion: "1", State: "ready", Reason: "signed",
				PublicHash: fingerprint, ParentName: "web", ParentUID: "cert-uid",
			}}},
			TrustBundles: transport.KubernetesPostureSection{Complete: true, Resources: bundles},
		})
	}
	mustReport := func(client *transport.AgentClient, cluster, fingerprint string, bundles ...transport.KubernetesPostureResource) []transport.KubernetesDesiredTrustBundle {
		t.Helper()
		resp, err := report(client, cluster, fingerprint, bundles...)
		if err != nil {
			t.Fatalf("report for %s: %v", cluster, err)
		}
		return resp.DesiredTrustBundles
	}
	refused := func(what string, client *transport.AgentClient, cluster, fingerprint string, bundles ...transport.KubernetesPostureResource) {
		t.Helper()
		resp, err := report(client, cluster, fingerprint, bundles...)
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("%s: code = %v err = %v, want PermissionDenied", what, status.Code(err), err)
		}
		if resp != nil && len(resp.DesiredTrustBundles) != 0 {
			t.Fatalf("%s returned desired bundles: %+v", what, resp.DesiredTrustBundles)
		}
		for _, other := range []string{idA, idC} {
			if strings.Contains(err.Error(), other) {
				t.Fatalf("%s: refusal names another agent: %v", what, err)
			}
		}
	}

	mustReport(clientA, c1, fpA)
	mustReport(clientB, c2, fpB)

	tok := seedScopedToken(t, h.store, h.tenant, "certs:read", "certs:write", "agents:write")
	ca, err := mtls.NewCA("served binding CA")
	if err != nil {
		t.Fatal(err)
	}
	st, body := secretsReq(t, h, http.MethodPost, "/api/v1/kubernetes/trust-rollouts", tok, map[string]any{
		"name": "platform-roots", "ca_bundle_pem": string(ca.BundlePEM()),
		"namespaces": []string{"apps"}, "clusters": []string{c1, c2},
	})
	if st != http.StatusCreated {
		t.Fatalf("start rollout = %d %s", st, body)
	}
	var rollout api.KubernetesTrustRollout
	if err := json.Unmarshal(body, &rollout); err != nil {
		t.Fatal(err)
	}
	getRollout := func() api.KubernetesTrustRollout {
		t.Helper()
		st, body := secretsReq(t, h, http.MethodGet, "/api/v1/kubernetes/trust-rollouts/"+rollout.ID, tok, nil)
		if st != http.StatusOK {
			t.Fatalf("get rollout = %d %s", st, body)
		}
		var out api.KubernetesTrustRollout
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	distributed := transport.KubernetesPostureResource{
		Name: "platform-roots", UID: "bundle-uid", ResourceVersion: "4", State: "ready", Reason: "distributed", PublicHash: rollout.BundleSHA256,
	}
	posture := func(capability, cluster string) (string, string) {
		t.Helper()
		rows, err := h.store.ListKubernetesControllerPosture(ctx, h.tenant, capability)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			if row.ClusterID == cluster {
				return row.ControllerID, row.ReportID
			}
		}
		return "", ""
	}
	controllerBefore, reportBefore := posture("trust-bundles", c1)
	if controllerBefore != idA || reportBefore == "" {
		t.Fatalf("setup posture for the canary cluster = %q %q", controllerBefore, reportBefore)
	}

	// Agent B reports the canary cluster as verified: refused, nothing changes.
	refused("other agent's report for a bound cluster", clientB, c1, fpB, distributed)
	if r := getRollout(); r.Clusters[0].State != "dispatched" || r.Clusters[1].State != "waiting" || r.Verified != 0 {
		t.Fatalf("a refused report moved the rollout: %+v", r)
	}
	if controller, report := posture("trust-bundles", c1); controller != controllerBefore || report != reportBefore {
		t.Fatalf("a refused report replaced the cluster posture: %q %q", controller, report)
	}
	prov, err := h.store.ListKubernetesCertificateProvenance(ctx, h.tenant, []string{fpA, fpB})
	if err != nil || len(prov[fpA]) != 1 || prov[fpA][0].ControllerID != idA || len(prov[fpB]) != 1 || prov[fpB][0].ClusterID != c2 {
		t.Fatalf("provenance after a refused report = %+v err=%v", prov, err)
	}

	// Agent A already controls c1 and cannot claim c2 as well.
	refused("bound agent reporting a second cluster", clientA, c2, fpA)
	if controller, _ := posture("trust-bundles", c2); controller != idMust(t, clientB, h, "k8s-bind-b") {
		t.Fatalf("second cluster posture controller = %q", controller)
	}

	// A's own reports keep working and still drive the rollout.
	if got := mustReport(clientA, c1, fpA); len(got) != 1 || got[0].Name != "platform-roots" {
		t.Fatalf("the controller was not told the desired bundle: %+v", got)
	}
	mustReport(clientA, c1, fpA, distributed)
	if r := getRollout(); r.Clusters[0].State != "verified" || r.Verified != 1 {
		t.Fatalf("the controller's own report did not verify its cluster: %+v", r)
	}

	// Offboard A: an unbound agent takes the cluster over; B stays on c2.
	st, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/agents/"+idA+"/offboard", tok, "k8s-bind-offboard", map[string]any{"reason": "host decommissioned"})
	if st != http.StatusOK {
		t.Fatalf("offboard agent = %d %s", st, body)
	}
	refused("agent bound to another cluster taking over", clientB, c1, fpB)
	mustReport(clientC, c1, fpB)
	if controller, _ := posture("trust-bundles", c1); controller != idC {
		t.Fatalf("after takeover the cluster controller = %q, want %q", controller, idC)
	}
	got, ok, err := h.store.GetKubernetesClusterController(ctx, h.tenant, c1)
	if err != nil || !ok || got.AgentID != idC {
		t.Fatalf("binding after takeover = %+v ok=%v err=%v", got, ok, err)
	}
}

func idMust(t *testing.T, _ *transport.AgentClient, h *servedHarness, name string) string {
	t.Helper()
	return agentRowID(h.tenant, name)
}
