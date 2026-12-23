// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func TestKubernetesControllerPostureEventProjectsTenantReadModels(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	log := openLog(t)
	report := projections.KubernetesControllerPostureReported{
		ReportID:  "33333333-3333-3333-3333-333333333333",
		AgentID:   "44444444-4444-4444-4444-444444444444",
		ClusterID: "sha256:" + strings.Repeat("a", 64), ReconcileIntervalSeconds: 30,
		CertificateSigning: projections.KubernetesPostureSection{Complete: true, Resources: []projections.KubernetesPostureResource{{
			Name: "web-csr", UID: "csr-uid", ResourceVersion: "17", State: "ready", Reason: "signed", PublicHash: strings.Repeat("b", 64),
		}}},
		CertificateRequests: &projections.KubernetesPostureSection{Complete: true, Resources: []projections.KubernetesPostureResource{{
			Namespace: "payments", Name: "web-6", UID: "request-uid-6", ResourceVersion: "18",
			State: "ready", Reason: "signed", PublicHash: strings.Repeat("d", 64),
			ParentName: "web", ParentUID: "certificate-uid",
		}}},
		NativeCertificates: &projections.KubernetesPostureSection{Complete: true, Resources: []projections.KubernetesPostureResource{{
			Namespace: "payments", Name: "api", UID: "native-uid", ResourceVersion: "19",
			State: "ready", Reason: "signed", PublicHash: strings.Repeat("e", 64),
		}}},
		TrustBundles: projections.KubernetesPostureSection{Complete: true, Resources: []projections.KubernetesPostureResource{{
			Name: "corp-roots", UID: "bundle-uid", ResourceVersion: "9", State: "ready", Reason: "distributed", PublicHash: strings.Repeat("c", 64),
		}}},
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
		t.Fatal(err)
	}
	for capability, wantName := range map[string]string{
		store.KubernetesPostureCertificateSigningRequests: "web-csr",
		store.KubernetesPostureCertManagerRequests:        "web-6",
		store.KubernetesPostureTrustBundles:               "corp-roots",
	} {
		rows, err := st.ListKubernetesControllerPosture(ctx, tenantA, capability)
		if err != nil || len(rows) != 1 || len(rows[0].Resources) != 1 || rows[0].Resources[0].Name != wantName || !rows[0].ReconcileComplete {
			t.Fatalf("%s rows = %+v err=%v", capability, rows, err)
		}
		other, err := st.ListKubernetesControllerPosture(ctx, tenantB, capability)
		if err != nil || len(other) != 0 {
			t.Fatalf("tenant B saw tenant A %s posture: %+v err=%v", capability, other, err)
		}
	}
	provenance, err := st.ListKubernetesCertificateProvenance(ctx, tenantA, []string{strings.Repeat("d", 64)})
	if err != nil || len(provenance[strings.Repeat("d", 64)]) != 1 || provenance[strings.Repeat("d", 64)][0].CertificateUID != "certificate-uid" {
		t.Fatalf("exact cert-manager provenance = %+v err=%v", provenance, err)
	}
	if provenance[strings.Repeat("d", 64)][0].Source != store.KubernetesProvenanceCertManager {
		t.Fatalf("a cert-manager request is labeled %q", provenance[strings.Repeat("d", 64)][0].Source)
	}
	native, err := st.ListKubernetesCertificateProvenance(ctx, tenantA, []string{strings.Repeat("e", 64)})
	if err != nil || len(native[strings.Repeat("e", 64)]) != 1 || native[strings.Repeat("e", 64)][0].Source != store.KubernetesProvenanceNative {
		t.Fatalf("a trstctl Certificate is not labeled native: %+v err=%v", native, err)
	}
	other, err := st.ListKubernetesCertificateProvenance(ctx, tenantB, []string{strings.Repeat("d", 64)})
	if err != nil || len(other) != 0 {
		t.Fatalf("cross-tenant cert-manager provenance = %+v err=%v", other, err)
	}
	report.ReportID = "77777777-7777-7777-7777-777777777777"
	report.CertificateRequests.Resources = nil // cert-manager garbage-collected its request
	payload, err = projections.MarshalKubernetesPostureReport(report)
	if err != nil {
		t.Fatal(err)
	}
	ev, err = log.Append(ctx, events.Event{Type: projections.EventKubernetesControllerPostureReported, TenantID: tenantA, Data: payload})
	if err != nil {
		t.Fatal(err)
	}
	if err := projections.New(st).Apply(ctx, ev); err != nil {
		t.Fatal(err)
	}
	provenance, err = st.ListKubernetesCertificateProvenance(ctx, tenantA, []string{strings.Repeat("d", 64)})
	if err != nil || len(provenance[strings.Repeat("d", 64)]) != 1 {
		t.Fatalf("garbage collection lost retained provenance: %+v err=%v", provenance, err)
	}
}

func TestKubernetesControllerPostureProjectionRejectsUnknownPayloadFields(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	payload := map[string]any{
		"report_id":                    "33333333-3333-3333-3333-333333333333",
		"agent_id":                     "44444444-4444-4444-4444-444444444444",
		"cluster_id":                   "sha256:" + strings.Repeat("a", 64),
		"reconcile_interval_seconds":   30,
		"certificate_signing_requests": map[string]any{"complete": true, "resources": []any{}},
		"trust_bundles":                map[string]any{"complete": true, "resources": []any{}},
		"raw_private_key":              "must never enter the event",
	}
	raw, _ := json.Marshal(payload)
	err := projections.New(st).Apply(ctx, events.Event{
		Type: projections.EventKubernetesControllerPostureReported, TenantID: tenantA,
		Time: time.Now().UTC(), Sequence: 1, Data: raw,
	})
	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("unknown credential-shaped event field error = %v", err)
	}
}

func TestKubernetesControllerPostureContractRejectsUnboundedOrNonMetadataValues(t *testing.T) {
	base := projections.KubernetesControllerPostureReported{
		ReportID:  "33333333-3333-3333-3333-333333333333",
		AgentID:   "44444444-4444-4444-4444-444444444444",
		ClusterID: "sha256:" + strings.Repeat("a", 64), ReconcileIntervalSeconds: 30,
		CertificateSigning: projections.KubernetesPostureSection{Complete: true, Resources: []projections.KubernetesPostureResource{{
			Name: "web-csr", UID: "csr-uid", ResourceVersion: "17", State: "ready", Reason: "signed", PublicHash: strings.Repeat("b", 64),
		}}},
		TrustBundles: projections.KubernetesPostureSection{Complete: true, Resources: []projections.KubernetesPostureResource{}},
	}
	for name, mutate := range map[string]func(*projections.KubernetesControllerPostureReported){
		"inline credential characters": func(report *projections.KubernetesControllerPostureReported) {
			report.CertificateSigning.Resources[0].UID = "-----BEGIN PRIVATE KEY-----"
		},
		"non digest public hash": func(report *projections.KubernetesControllerPostureReported) {
			report.CertificateSigning.Resources[0].PublicHash = "raw-csr"
		},
		"arbitrary failure text": func(report *projections.KubernetesControllerPostureReported) {
			report.TrustBundles.Complete = false
			report.TrustBundles.FailureCode = "token=secret"
		},
		"CSR reason on trust bundle": func(report *projections.KubernetesControllerPostureReported) {
			report.TrustBundles.Resources = []projections.KubernetesPostureResource{{
				Name: "corp-roots", UID: "bundle-uid", ResourceVersion: "9", State: "failed", Reason: "issuer_binding_mismatch",
			}}
		},
		"unrecognized CSR reason": func(report *projections.KubernetesControllerPostureReported) {
			report.CertificateSigning.Resources[0].Reason = "unrecognized_reason"
		},
		"cert-manager ready without exact owner": func(report *projections.KubernetesControllerPostureReported) {
			report.CertificateRequests = &projections.KubernetesPostureSection{Complete: true, Resources: []projections.KubernetesPostureResource{{
				Namespace: "apps", Name: "leaf-1", UID: "request-uid", ResourceVersion: "2", State: "ready", Reason: "signed", PublicHash: strings.Repeat("d", 64),
			}}}
		},
		"cert-manager raw certificate rather than fingerprint": func(report *projections.KubernetesControllerPostureReported) {
			report.CertificateRequests = &projections.KubernetesPostureSection{Complete: true, Resources: []projections.KubernetesPostureResource{{
				Namespace: "apps", Name: "leaf-1", UID: "request-uid", ResourceVersion: "2", State: "ready", Reason: "signed", PublicHash: "-----BEGIN CERTIFICATE-----",
				ParentName: "leaf", ParentUID: "certificate-uid",
			}}}
		},
		"cert-manager parent on unrelated CSR": func(report *projections.KubernetesControllerPostureReported) {
			report.CertificateSigning.Resources[0].ParentUID = "certificate-uid"
			report.CertificateSigning.Resources[0].ParentName = "leaf"
		},
		"unbounded resources": func(report *projections.KubernetesControllerPostureReported) {
			resource := report.CertificateSigning.Resources[0]
			report.CertificateSigning.Resources = make([]projections.KubernetesPostureResource, 2001)
			for i := range report.CertificateSigning.Resources {
				report.CertificateSigning.Resources[i] = resource
				report.CertificateSigning.Resources[i].UID = "uid-" + fmt.Sprint(i)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			report := base
			report.CertificateSigning.Resources = append([]projections.KubernetesPostureResource(nil), base.CertificateSigning.Resources...)
			mutate(&report)
			if _, err := projections.MarshalKubernetesPostureReport(report); err == nil {
				t.Fatal("invalid Kubernetes posture report was accepted")
			}
		})
	}
}

func TestKubernetesControllerPostureContractAcceptsIssuerBindingFailures(t *testing.T) {
	for _, reason := range []string{"issuer_binding_mismatch", "invalid_signer_name"} {
		t.Run(reason, func(t *testing.T) {
			report := projections.KubernetesControllerPostureReported{
				ReportID:  "33333333-3333-3333-3333-333333333333",
				AgentID:   "44444444-4444-4444-4444-444444444444",
				ClusterID: "sha256:" + strings.Repeat("a", 64), ReconcileIntervalSeconds: 30,
				CertificateSigning: projections.KubernetesPostureSection{Complete: true, Resources: []projections.KubernetesPostureResource{{
					Name: "rejected-csr", UID: "csr-uid", ResourceVersion: "17", State: "failed", Reason: reason,
				}}},
				TrustBundles: projections.KubernetesPostureSection{Complete: true},
			}
			if _, err := projections.MarshalKubernetesPostureReport(report); err != nil {
				t.Fatalf("agent's closed-set rejection reason was refused: %v", err)
			}
		})
	}
}

func TestKubernetesControllerPostureContractAcceptsBoundedListFailure(t *testing.T) {
	report := projections.KubernetesControllerPostureReported{
		ReportID:  "33333333-3333-3333-3333-333333333333",
		AgentID:   "44444444-4444-4444-4444-444444444444",
		ClusterID: "sha256:" + strings.Repeat("a", 64), ReconcileIntervalSeconds: 30,
		CertificateSigning: projections.KubernetesPostureSection{FailureCode: "reconcile_failed", Resources: []projections.KubernetesPostureResource{{
			Name: "large-csr", UID: "csr-uid", ResourceVersion: "17", State: "failed", Reason: "api_response_too_large",
		}}},
		TrustBundles: projections.KubernetesPostureSection{Complete: true},
	}
	if _, err := projections.MarshalKubernetesPostureReport(report); err != nil {
		t.Fatalf("bounded list failure was refused: %v", err)
	}
}

// The controller reports a refused issuer token in each section that signs through it, so
// the console and the command line show the reason instead of a bare controller error.
func TestKubernetesControllerPostureContractAcceptsARefusedIssuerToken(t *testing.T) {
	resource := []projections.KubernetesPostureResource{{Name: "web", UID: "uid", ResourceVersion: "2", State: "failed", Reason: "token_refused"}}
	namespaced := []projections.KubernetesPostureResource{{Namespace: "apps", Name: "web", UID: "uid", ResourceVersion: "2", State: "failed", Reason: "token_refused"}}
	report := projections.KubernetesControllerPostureReported{
		ReportID:  "33333333-3333-3333-3333-333333333333",
		AgentID:   "44444444-4444-4444-4444-444444444444",
		ClusterID: "sha256:" + strings.Repeat("a", 64), ReconcileIntervalSeconds: 30,
		CertificateSigning:  projections.KubernetesPostureSection{FailureCode: "reconcile_failed", Resources: resource},
		CertificateRequests: &projections.KubernetesPostureSection{FailureCode: "reconcile_failed", Resources: namespaced},
		NativeCertificates:  &projections.KubernetesPostureSection{FailureCode: "reconcile_failed", Resources: namespaced},
		TrustBundles:        projections.KubernetesPostureSection{Complete: true},
	}
	if _, err := projections.MarshalKubernetesPostureReport(report); err != nil {
		t.Fatalf("a refused token was not accepted as a reason: %v", err)
	}
}
