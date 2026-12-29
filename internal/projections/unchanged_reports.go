// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"encoding/json"
	"fmt"
	"time"

	cryptoboundary "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/revcacheposture"
	"trstctl.com/trstctl/internal/store"
)

// ReportRecordedAgainAfter is how long an agent's or a Kubernetes controller's report
// that says nothing new goes unrecorded. Agents report every 30 seconds, and every event
// stays in the log for good.
const ReportRecordedAgainAfter = 24 * time.Hour

// AgentHeartbeatDigest names what an agent.heartbeat payload says about its agent. Two
// heartbeats with one digest differ only in what moves with every heartbeat: the agent's
// clock, counters, when something was last checked, and the signature over each report.
//
// It reads the payload as it goes into the event, so a replay finds the same digest.
func AgentHeartbeatDigest(payload []byte) (string, error) {
	var said AgentHeartbeat
	if err := json.Unmarshal(payload, &said); err != nil {
		return "", fmt.Errorf("projections: read agent heartbeat: %w", err)
	}
	said.AgentTimeUnixMilli = 0
	said.WorkloadAPISVIDs = nil // issued since the agent started
	if report := said.EnrollmentProxy; report != nil {
		report.UpstreamFailures, report.ForwardedRequests, report.RefusedRequests = 0, 0, 0
		report.LastForwardedAt, report.LastFailoverAt = nil, nil
	}
	if report := said.RelayPlugins; report != nil {
		report.IssuedAtUnix, report.Statement, report.Signature = 0, "", nil
	}
	if report := said.RevocationCaches; report != nil {
		report.IssuedAtUnix, report.Statement, report.Signature = 0, "", nil
		for i := range report.Entries {
			settleRevocationCacheEntry(&report.Entries[i])
		}
	}
	if report := said.SSHKRL; report != nil {
		report.IssuedAtUnix, report.Statement, report.Signature = 0, "", nil
		report.Receipt.CheckedAtUnix = 0
	}
	settled, err := json.Marshal(said)
	if err != nil {
		return "", fmt.Errorf("projections: digest agent heartbeat: %w", err)
	}
	return cryptoboundary.SHA256Hex(settled), nil
}

// settleRevocationCacheEntry leaves which cache an entry is about and whether it can
// answer: its status, freshness and signature check.
func settleRevocationCacheEntry(entry *revcacheposture.Entry) {
	entry.CachedResponses, entry.ServedRequests, entry.RefusedRequests = 0, 0, 0
	entry.ThisUpdateUnix, entry.NextUpdateUnix, entry.LastValidatedAtUnix = 0, 0, 0
}

// KubernetesPostureDigest names what a controller's report says about its cluster:
// everything but the report's own ID.
func KubernetesPostureDigest(report KubernetesControllerPostureReported) (string, error) {
	report.ReportID = ""
	said, err := json.Marshal(report)
	if err != nil {
		return "", fmt.Errorf("projections: digest Kubernetes posture report: %w", err)
	}
	return cryptoboundary.SHA256Hex(said), nil
}

// AgentHeartbeatRow is the agents row of a heartbeat, given when it reached the control
// plane.
func AgentHeartbeatRow(tenantID string, pl AgentHeartbeat, at time.Time) (store.Agent, error) {
	row := store.Agent{
		ID: pl.ID, TenantID: tenantID, Name: pl.Agent, Status: pl.Status,
		Version: pl.Version, Roles: pl.Roles, LastSeenAt: &at, CreatedAt: at,
	}
	// A194: the agent's clock against the time this heartbeat arrived. Both come off the
	// event when it is recorded, so a replay records the same skew.
	if pl.AgentTimeUnixMilli > 0 {
		skew := pl.AgentTimeUnixMilli - at.UnixMilli()
		row.ClockSkewMillis, row.ClockSkewObservedAt = &skew, &at
	}
	// B3: posture is written only when the beat carried it. A nil pointer
	// leaves ReportedAt nil, and the upsert reads that as "this beat says
	// nothing" rather than "this host is not serving".
	if pl.WorkloadAPIServed != nil {
		row.WorkloadAPIServed = *pl.WorkloadAPIServed
		if pl.WorkloadAPISVIDs != nil {
			row.WorkloadAPISVIDs = *pl.WorkloadAPISVIDs
		}
		row.WorkloadAPIReportedAt = &at
	}
	if report := pl.EnrollmentProxy; report != nil {
		row.EnrollmentProxyServing = report.Serving
		row.EnrollmentProxySegment = report.Segment
		row.EnrollmentProxyPublicURL = report.PublicURL
		row.EnrollmentProxyHealthyUpstreams = report.HealthyUpstreams
		row.EnrollmentProxyUnhealthyUpstreams = report.UnhealthyUpstreams
		row.EnrollmentProxyUnknownUpstreams = report.UnknownUpstreams
		row.EnrollmentProxyUpstreamFailures = report.UpstreamFailures
		row.EnrollmentProxyForwarded = report.ForwardedRequests
		row.EnrollmentProxyRefused = report.RefusedRequests
		row.EnrollmentProxyLastForwardedAt = report.LastForwardedAt
		row.EnrollmentProxyLastFailoverAt = report.LastFailoverAt
		row.EnrollmentProxyReportedAt = &at
	}
	if report := pl.RelayPlugins; report != nil {
		row.RelayPlugins = report.Plugins
		row.RelayPluginsStatement = report.Statement
		row.RelayPluginsSignature = append([]byte(nil), report.Signature...)
		row.RelayPluginsSignerFingerprint = report.SignerFingerprint
		reported := time.Unix(report.IssuedAtUnix, 0).UTC()
		row.RelayPluginsReportedAt = &reported
	}
	if report := pl.Executors; report != nil {
		encoded, err := json.Marshal(report)
		if err != nil {
			return store.Agent{}, err
		}
		row.Executors = encoded
		row.ExecutorsReportedAt = &at
	}
	if report := pl.SSHKRL; report != nil {
		encoded, err := json.Marshal(report.Receipt)
		if err != nil {
			return store.Agent{}, err
		}
		row.SSHKRL = encoded
		row.SSHKRLStatement = report.Statement
		row.SSHKRLSignature = append([]byte(nil), report.Signature...)
		row.SSHKRLSignerFingerprint = report.SignerFingerprint
		reported := time.Unix(report.IssuedAtUnix, 0).UTC()
		row.SSHKRLReportedAt = &reported
	}
	if report := pl.RevocationCaches; report != nil {
		row.RevocationCaches = report.Entries
		row.RevocationCachesStatement = report.Statement
		row.RevocationCachesSignature = append([]byte(nil), report.Signature...)
		row.RevocationCachesSignerFingerprint = report.SignerFingerprint
		reported := time.Unix(report.IssuedAtUnix, 0).UTC()
		row.RevocationCachesReportedAt = &reported
	}
	return row, nil
}
