// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"sort"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// errKubernetesClusterNotControlled deliberately names no other agent.
var errKubernetesClusterNotControlled = status.Error(codes.PermissionDenied,
	"this agent is not the controller for the reported Kubernetes cluster")

type boundIdempotentRunner interface {
	DoBound(context.Context, string, string, string, func(context.Context) ([]byte, error)) ([]byte, error)
}

// ReportKubernetesPosture accepts one fixed-shape, metadata-only controller
// report over the served agent mTLS channel. Tenant and controller identity come
// from the verified peer certificate, then one immutable event becomes the sole
// source for both PostgreSQL posture projections (AN-1/AN-2/AN-5).
func (a *agentService) ReportKubernetesPosture(ctx context.Context, req *transport.KubernetesPostureRequest) (*transport.KubernetesPostureResponse, error) {
	ctx, info, release, err := a.beginPeerWork(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "Kubernetes posture report is required")
	}
	if a.log == nil || a.store == nil {
		return nil, status.Error(codes.FailedPrecondition, "Kubernetes posture event projection is not configured")
	}
	idem, ok := a.idem.(boundIdempotentRunner)
	if !ok || idem == nil {
		return nil, status.Error(codes.FailedPrecondition, "Kubernetes posture idempotency is not configured")
	}

	report := projections.KubernetesControllerPostureReported{
		ReportID: req.ReportID, AgentID: agentRowID(info.TenantID, info.CommonName),
		ClusterID: req.ClusterID, ReconcileIntervalSeconds: req.ReconcileIntervalSeconds,
		CertificateSigning: transportKubernetesPostureSection(req.CertificateSigning),
		TrustBundles:       transportKubernetesPostureSection(req.TrustBundles),
	}
	if req.CertificateRequests != nil {
		section := transportKubernetesPostureSection(*req.CertificateRequests)
		report.CertificateRequests = &section
		sortKubernetesPostureResources(section.Resources)
	}
	if req.NativeCertificates != nil {
		section := transportKubernetesPostureSection(*req.NativeCertificates)
		report.NativeCertificates = &section
		sortKubernetesPostureResources(section.Resources)
	}
	sortKubernetesPostureResources(report.CertificateSigning.Resources)
	sortKubernetesPostureResources(report.TrustBundles.Resources)
	payload, err := projections.MarshalKubernetesPostureReport(report)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid Kubernetes posture report: %v", err)
	}
	// A cluster is reported only by its bound controller agent. Refuse before
	// appending, and return nothing (including desired bundles) on refusal.
	allowed, err := a.store.CheckKubernetesClusterController(ctx, info.TenantID, report.ClusterID, report.AgentID)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "check Kubernetes cluster controller: %v", err)
	}
	if !allowed {
		return nil, errKubernetesClusterNotControlled
	}
	response, err := a.recordKubernetesPosture(ctx, info, idem, report, payload)
	if err != nil {
		return nil, err
	}
	// A138: what the cluster should hold now. Read after the receipt, never
	// cached with it, so a replayed report still learns the current rollouts.
	desired, err := a.store.DesiredKubernetesTrustBundles(ctx, info.TenantID, report.ClusterID)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "read Kubernetes trust rollouts: %v", err)
	}
	for _, bundle := range desired {
		response.DesiredTrustBundles = append(response.DesiredTrustBundles, transport.KubernetesDesiredTrustBundle{
			RolloutID: bundle.RolloutID, Name: bundle.Name, CABundlePEM: bundle.CABundlePEM, BundleSHA256: bundle.BundleSHA256,
			ConfigMapName: bundle.ConfigMapName, Key: bundle.BundleKey, Namespaces: bundle.Namespaces,
		})
	}
	return response, nil
}

// recordKubernetesPosture records a report and returns its receipt. A report that says
// what the cluster's recorded one did is not recorded again: it only marks the posture as
// reported now, and its receipt names when that one was recorded.
func (a *agentService) recordKubernetesPosture(ctx context.Context, info mtls.PeerCertInfo, idem boundIdempotentRunner,
	report projections.KubernetesControllerPostureReported, payload []byte) (*transport.KubernetesPostureResponse, error) {
	digest, err := projections.KubernetesPostureDigest(report)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "digest Kubernetes posture report: %v", err)
	}
	recordedAt, unchanged, err := a.store.RefreshKubernetesControllerPosture(ctx, info.TenantID, report.ClusterID, report.AgentID,
		digest, time.Now().UTC(), projections.ReportRecordedAgainAfter)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "refresh Kubernetes posture: %v", err)
	}
	if unchanged {
		return &transport.KubernetesPostureResponse{
			TenantID: info.TenantID, ReportID: report.ReportID, RecordedAtUnix: recordedAt.Unix(),
		}, nil
	}
	// The event carries a difference from the recorded list where that is shorter. The
	// request's binding stays the whole report, so a retry of one report ID matches.
	recorded := report
	recorded.FullDigest = digest
	if err := a.recordKubernetesPostureDeltas(ctx, info.TenantID, &recorded, time.Now().UTC()); err != nil {
		return nil, status.Errorf(codes.Internal, "read recorded Kubernetes posture: %v", err)
	}
	// The last release reads a full report of what it knows. It goes without the digest,
	// which the projection then takes from the report itself.
	eventType, readable := projections.EventKubernetesControllerPostureObserved, recorded
	readable.FullDigest = ""
	if projections.LastReleaseReadsKubernetesPosture(readable) {
		eventType, recorded = projections.EventKubernetesControllerPostureReported, readable
	}
	eventPayload, err := projections.MarshalKubernetesPostureReport(recorded)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid Kubernetes posture report: %v", err)
	}
	binding := "sha256:" + crypto.SHA256Hex(payload)
	key := "agent-kubernetes-posture:" + report.AgentID + ":" + report.ReportID
	eventID := "k8s-posture-" + crypto.SHA256Hex([]byte(info.TenantID+"\x00"+report.AgentID+"\x00"+report.ReportID))
	encoded, err := idem.DoBound(ctx, info.TenantID, key, binding, func(ctx context.Context) ([]byte, error) {
		ev, err := a.log.Append(ctx, events.Event{
			ID: eventID, Type: eventType, TenantID: info.TenantID, Data: eventPayload,
			Actor: &events.Actor{Subject: "agent:" + info.CommonName, Roles: []string{"agent"}},
		})
		if err != nil {
			return nil, err
		}
		if err := projections.New(a.store).Apply(ctx, ev); err != nil {
			return nil, err
		}
		// A concurrent first report can win the binding; the projection then
		// projected nothing for this event, so do not acknowledge it.
		bound, ok, err := a.store.GetKubernetesClusterController(ctx, info.TenantID, report.ClusterID)
		if err != nil {
			return nil, err
		}
		if !ok || bound.AgentID != report.AgentID {
			return nil, errKubernetesClusterNotControlled
		}
		return json.Marshal(transport.KubernetesPostureResponse{
			TenantID: info.TenantID, ReportID: report.ReportID, RecordedAtUnix: ev.Time.Unix(),
		})
	})
	if err != nil {
		switch err {
		case errKubernetesClusterNotControlled:
			return nil, err
		case orchestrator.ErrIdempotencyConflict:
			return nil, status.Error(codes.AlreadyExists, "Kubernetes posture report id was already used for different metadata")
		case orchestrator.ErrInProgress:
			return nil, status.Error(codes.Aborted, "Kubernetes posture report is already being recorded")
		default:
			return nil, status.Errorf(codes.Internal, "record Kubernetes posture report: %v", err)
		}
	}
	var response transport.KubernetesPostureResponse
	if err := json.Unmarshal(encoded, &response); err != nil {
		return nil, status.Error(codes.Internal, "decode Kubernetes posture report receipt")
	}
	return &response, nil
}

// recordKubernetesPostureDeltas turns the sections of certificate requests and certificates
// into the difference from what the cluster has recorded, where that is shorter. A section is
// recorded in full when nothing is recorded for the cluster yet, another controller recorded
// it, its list was not recorded in full for a day, or its failure code changed.
func (a *agentService) recordKubernetesPostureDeltas(ctx context.Context, tenantID string, report *projections.KubernetesControllerPostureReported, now time.Time) error {
	for _, target := range []struct {
		capability string
		section    **projections.KubernetesPostureSection
	}{
		{store.KubernetesPostureCertManagerRequests, &report.CertificateRequests},
		{store.KubernetesPostureNativeCertificates, &report.NativeCertificates},
	} {
		if *target.section == nil {
			continue
		}
		section := **target.section // the caller's report keeps its whole list
		held, found, err := a.store.KubernetesPostureSection(ctx, tenantID, report.ClusterID, target.capability)
		if err != nil {
			return err
		}
		if !found || held.ControllerID != report.AgentID || held.FullRecordedAt.IsZero() ||
			now.Sub(held.FullRecordedAt) >= projections.ReportRecordedAgainAfter ||
			held.ReconcileComplete != section.Complete || held.FailureCode != section.FailureCode {
			continue
		}
		if delta := projections.KubernetesPostureDeltaOf(held.Resources, section.Resources); delta != nil {
			section.Delta, section.Resources = delta, []projections.KubernetesPostureResource{}
			*target.section = &section
		}
	}
	return nil
}

func (b *bulkheadedAgentService) ReportKubernetesPosture(ctx context.Context, req *transport.KubernetesPostureRequest) (*transport.KubernetesPostureResponse, error) {
	next, ok := b.next.(transport.KubernetesPostureServiceServer)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "Kubernetes posture reporting is not implemented")
	}
	return runAgentBulkhead(ctx, b.pool, "kubernetes_posture", b.metrics, func(ctx context.Context) (*transport.KubernetesPostureResponse, error) {
		return next.ReportKubernetesPosture(ctx, req)
	})
}

func transportKubernetesPostureSection(section transport.KubernetesPostureSection) projections.KubernetesPostureSection {
	resources := make([]projections.KubernetesPostureResource, 0, len(section.Resources))
	for _, resource := range section.Resources {
		resources = append(resources, projections.KubernetesPostureResource{
			Namespace: resource.Namespace, Name: resource.Name, UID: resource.UID,
			ResourceVersion: resource.ResourceVersion, State: resource.State,
			Reason: resource.Reason, PublicHash: resource.PublicHash,
			ParentUID: resource.ParentUID, ParentName: resource.ParentName,
		})
	}
	return projections.KubernetesPostureSection{Complete: section.Complete, FailureCode: section.FailureCode, Resources: resources, Total: section.Total}
}

func sortKubernetesPostureResources(resources []projections.KubernetesPostureResource) {
	sort.Slice(resources, func(i, j int) bool {
		left, right := resources[i], resources[j]
		if left.Namespace != right.Namespace {
			return left.Namespace < right.Namespace
		}
		if left.Name != right.Name {
			return left.Name < right.Name
		}
		return left.UID < right.UID
	})
}
