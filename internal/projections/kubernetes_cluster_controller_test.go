// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

const (
	bindAgentA = "aaaaaaaa-0000-4000-8000-00000000000a"
	bindAgentB = "bbbbbbbb-0000-4000-8000-00000000000b"
)

// A cluster is reported only by its first controller agent. Violating events
// appended directly (as a replay or a bypassing writer would) project nothing.
func TestKubernetesClusterControllerBindingProjectsNothingForViolatingEvents(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	log := openLog(t)
	c1, c2 := "sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("2", 64)
	send := func(agent, cluster, reportID, fingerprint string) {
		t.Helper()
		report := projections.KubernetesControllerPostureReported{
			ReportID: reportID, AgentID: agent, ClusterID: cluster, ReconcileIntervalSeconds: 30,
			CertificateSigning: projections.KubernetesPostureSection{Complete: true, Resources: []projections.KubernetesPostureResource{}},
			CertificateRequests: &projections.KubernetesPostureSection{Complete: true, Resources: []projections.KubernetesPostureResource{{
				Namespace: "payments", Name: "web", UID: "req-" + fingerprint[:4], ResourceVersion: "1", State: "ready", Reason: "signed",
				PublicHash: fingerprint, ParentName: "web", ParentUID: "cert-uid",
			}}},
			TrustBundles: projections.KubernetesPostureSection{Complete: true, Resources: []projections.KubernetesPostureResource{}},
		}
		payload, err := projections.MarshalKubernetesPostureReport(report)
		if err != nil {
			t.Fatal(err)
		}
		ev, err := log.Append(ctx, events.Event{Type: projections.EventKubernetesControllerPostureReported, TenantID: tenantA, Data: payload})
		if err != nil {
			t.Fatal(err)
		}
		if err := projections.New(st).Apply(ctx, ev); err != nil {
			t.Fatalf("a refused report must project nothing, not fail the projector: %v", err)
		}
	}
	rows := func(capability string) []store.KubernetesControllerPosture {
		t.Helper()
		out, err := st.ListKubernetesControllerPosture(ctx, tenantA, capability)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	fpA, fpB, fpC := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	const reportA1 = "11111111-aaaa-4000-8000-000000000001"
	send(bindAgentA, c1, reportA1, fpA)
	if got, ok, err := st.GetKubernetesClusterController(ctx, tenantA, c1); err != nil || !ok || got.AgentID != bindAgentA {
		t.Fatalf("first report did not bind: %+v ok=%v err=%v", got, ok, err)
	}

	// Another agent, same cluster.
	send(bindAgentB, c1, "22222222-bbbb-4000-8000-000000000001", fpB)
	// The bound agent, a second cluster.
	send(bindAgentA, c2, "22222222-aaaa-4000-8000-000000000002", fpC)

	if got := rows(store.KubernetesPostureCertManagerRequests); len(got) != 1 || got[0].ClusterID != c1 || got[0].ControllerID != bindAgentA || got[0].ReportID != reportA1 {
		t.Fatalf("a violating report changed posture: %+v", got)
	}
	if got := rows(store.KubernetesPostureTrustBundles); len(got) != 1 || got[0].ClusterID != c1 {
		t.Fatalf("a violating report created a phantom cluster: %+v", got)
	}
	prov, err := st.ListKubernetesCertificateProvenance(ctx, tenantA, []string{fpA, fpB, fpC})
	if err != nil || len(prov[fpA]) != 1 || len(prov[fpB]) != 0 || len(prov[fpC]) != 0 {
		t.Fatalf("provenance after violating reports = %+v err=%v", prov, err)
	}
	known := map[string]bool{}
	if err := st.WithTenant(ctx, tenantA, func(tx pgxTx) error {
		var err error
		known, err = st.KnownKubernetesClustersTx(ctx, tx, tenantA)
		return err
	}); err != nil || len(known) != 1 || !known[c1] {
		t.Fatalf("known clusters = %+v err=%v", known, err)
	}
	if _, ok, _ := st.GetKubernetesClusterController(ctx, tenantA, c2); ok {
		t.Fatal("a violating report bound a second cluster")
	}

	// The bound agent stays valid until it is offboarded; then another agent
	// takes the cluster over.
	if _, err := st.AgentOffboarded(ctx, tenantA, bindAgentA); err != nil {
		t.Fatal(err)
	}
	off := store.Agent{ID: bindAgentA, TenantID: tenantA, Name: "a", Status: "offboarded", CreatedAt: timeNow()}
	offAt := off.CreatedAt
	off.OffboardedAt = &offAt
	if err := st.WithTenant(ctx, tenantA, func(tx pgxTx) error { return st.ApplyAgentOffboardedTx(ctx, tx, off) }); err != nil {
		t.Fatal(err)
	}
	send(bindAgentB, c1, "33333333-bbbb-4000-8000-000000000003", fpB)
	if got, ok, err := st.GetKubernetesClusterController(ctx, tenantA, c1); err != nil || !ok || got.AgentID != bindAgentB {
		t.Fatalf("takeover after offboarding: %+v ok=%v err=%v", got, ok, err)
	}
	prov, err = st.ListKubernetesCertificateProvenance(ctx, tenantA, []string{fpB})
	if err != nil || len(prov[fpB]) != 1 {
		t.Fatalf("provenance after takeover = %+v err=%v", prov, err)
	}
}

type pgxTx = pgx.Tx

func timeNow() time.Time { return time.Now().UTC() }
