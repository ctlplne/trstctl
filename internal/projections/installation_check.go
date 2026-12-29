// SPDX-License-Identifier: BUSL-1.1
package projections

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// InstallationCheckCompletedDestination names the completed effect of an
// issued -> deployed edge recorded after a verified installation check.
const InstallationCheckCompletedDestination = "endpoint.installation_check"

const (
	EventInstallationCheckRequested = "endpoint.installation_check.requested"
	EventInstallationCheckAnswered  = "endpoint.installation_check.answered"
)

// InstallationCheckRequested binds the reviewed public identifiers to a
// digest of the exact request sent to the host. No local paths enter history.
// RenewalKey is the operator's reviewed choice for the next renewal.
type InstallationCheckRequested struct {
	IdentityID     string `json:"identity_id"`
	CertificateID  string `json:"certificate_id"`
	CheckID        string `json:"check_id"`
	TargetID       string `json:"target_id"`
	TargetRevision string `json:"target_revision"`
	AgentID        string `json:"agent_id"`
	Connector      string `json:"connector"`
	VerifyAddress  string `json:"verify_address"`
	ServerName     string `json:"server_name"`
	RenewalKey     string `json:"renewal_key"`
	Fingerprint    string `json:"fingerprint"`
	ReviewSHA256   string `json:"review_sha256"`
	RequestSHA256  string `json:"request_sha256"`
	RequestedBy    string `json:"requested_by"`
	IdempotencyKey string `json:"idempotency_key"`
}

// Validate rejects an incomplete request before it can enter history.
func (p InstallationCheckRequested) Validate() error {
	for _, id := range []string{p.IdentityID, p.CertificateID, p.CheckID, p.TargetID, p.AgentID} {
		if !canonicalUUID(id) {
			return errors.New("installation check requires an identity, certificate, request, target and agent")
		}
	}
	for _, d := range []string{p.Fingerprint, p.ReviewSHA256, p.RequestSHA256} {
		if d == "" || !optionalSHA256Hex(d) {
			return errors.New("installation request is missing a valid certificate, review or job digest")
		}
	}
	if strings.TrimSpace(p.TargetRevision) == "" || strings.TrimSpace(p.RequestedBy) == "" || strings.TrimSpace(p.IdempotencyKey) == "" ||
		len(p.TargetRevision) > 256 || len(p.RequestedBy) > 512 || len(p.IdempotencyKey) > 256 {
		return errors.New("installation request requires a target revision, named requester and request key")
	}
	switch p.RenewalKey {
	case store.InstallationRenewalKeyUnchanged, store.InstallationRenewalKeyHostGenerated:
	default:
		return errors.New("installation request requires an explicit renewal key choice")
	}
	if !installationListener(p.VerifyAddress, p.ServerName) || p.Connector == "" || len(p.Connector) > 64 {
		return errors.New("installation request requires a connector and an exact listener")
	}
	return nil
}

func installationListener(address, serverName string) bool {
	host, port, err := net.SplitHostPort(address)
	n, portErr := strconv.ParseUint(port, 10, 16)
	return err == nil && host != "" && portErr == nil && n != 0 && serverName != "" &&
		len(address)+len(serverName) <= 512 && !strings.ContainsAny(address+serverName, " \t\r\n\x00*")
}

// InstallationCheckAnswered references the already verified job receipt
// using the job reference and attempt. A refusal has no successful observation.
// The signed receipt lets an auditor check the host's statement offline.
type InstallationCheckAnswered struct {
	CheckID           string `json:"check_id"`
	IdentityID        string `json:"identity_id"`
	AgentID           string `json:"agent_id"`
	RequestSHA256     string `json:"request_sha256"`
	JobRef            int64  `json:"job_ref"`
	Attempt           int    `json:"attempt"`
	ObservedAtUnix    int64  `json:"observed_at_unix,omitempty"`
	EvidenceDigest    string `json:"evidence_digest,omitempty"`
	FailureCode       string `json:"failure_code,omitempty"`
	ReceiptStatement  string `json:"receipt_statement,omitempty"`
	ReceiptSignature  string `json:"receipt_signature_base64"`
	SignerFingerprint string `json:"signer_fingerprint"`
	Agent             string `json:"agent"`
}

// Validate checks the answer's shape and its tenant-scoped job reference.
func (p InstallationCheckAnswered) Validate(tenantID string) error {
	if !canonicalUUID(p.CheckID) || !canonicalUUID(p.IdentityID) || !canonicalUUID(p.AgentID) || p.RequestSHA256 == "" || !optionalSHA256Hex(p.RequestSHA256) {
		return errors.New("installation answer requires a check, identity, agent and request digest")
	}
	row, ok := OutboxRowID(tenantID, p.JobRef)
	if !ok || row <= 0 || EventOutboxRef(tenantID, row) != p.JobRef || p.Attempt <= 0 {
		return errors.New("installation answer requires a tenant-scoped job reference and attempt")
	}
	signature, err := base64.StdEncoding.DecodeString(p.ReceiptSignature)
	if err != nil || len(signature) == 0 || len(signature) > 1024 || p.SignerFingerprint == "" || !optionalSHA256Hex(strings.ToLower(p.SignerFingerprint)) ||
		strings.TrimSpace(p.Agent) == "" || len(p.Agent) > 256 || len(p.ReceiptStatement) > 4096 {
		return errors.New("installation answer requires the host's signed receipt")
	}
	switch p.FailureCode {
	case "":
		if p.ObservedAtUnix <= 0 || p.EvidenceDigest == "" || !optionalSHA256Hex(p.EvidenceDigest) || p.ReceiptStatement == "" {
			return errors.New("installation success requires a time, evidence digest and receipt statement")
		}
	case "invalid_request", "unreadable_files", "material_mismatch", "listener_mismatch", "host_refused":
		if p.ObservedAtUnix != 0 || p.EvidenceDigest != "" {
			return errors.New("a refused installation check cannot report a successful observation")
		}
	default:
		return errors.New("installation answer has an unknown failure code")
	}
	return nil
}

func (p *Projector) applyInstallationCheckTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	switch e.Type {
	case EventInstallationCheckRequested:
		var v InstallationCheckRequested
		if err := decode(e, &v); err != nil {
			return true, err
		}
		if err := v.Validate(); err != nil {
			return true, err
		}
		return true, p.store.ApplyInstallationRequestTx(ctx, tx, store.InstallationCheck{
			TenantID: e.TenantID, IdentityID: v.IdentityID, CertificateID: v.CertificateID, CheckID: v.CheckID,
			TargetID: v.TargetID, TargetRevision: v.TargetRevision, AgentID: v.AgentID, Fingerprint: v.Fingerprint,
			Connector: v.Connector, VerifyAddress: v.VerifyAddress, ServerName: v.ServerName,
			RenewalKey: v.RenewalKey, RequestedBy: v.RequestedBy,
			ReviewSHA256: v.ReviewSHA256, RequestSHA256: v.RequestSHA256, RequestedAt: e.Time, EventSequence: e.Sequence,
		})
	case EventInstallationCheckAnswered:
		var v InstallationCheckAnswered
		if err := decode(e, &v); err != nil {
			return true, err
		}
		if err := v.Validate(e.TenantID); err != nil {
			return true, err
		}
		answer := store.InstallationCheck{TenantID: e.TenantID, CheckID: v.CheckID, AgentID: v.AgentID, RequestSHA256: v.RequestSHA256,
			Status: store.InstallationCheckFailed, FailureCode: v.FailureCode, EventSequence: e.Sequence}
		if v.FailureCode == "" {
			answer.Status, answer.EvidenceDigest = store.InstallationCheckVerified, v.EvidenceDigest
			answer.ObservedAt = timePointer(time.Unix(v.ObservedAtUnix, 0).UTC())
		}
		return true, p.store.ApplyInstallationAnswerTx(ctx, tx, answer)
	}
	return false, nil
}
