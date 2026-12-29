// SPDX-License-Identifier: BUSL-1.1

// Package notify defines the shared notification surface that trstctl emits
// operational alerts to. Expiration alerts (F6) are the first producer; later
// features (CT monitoring F17, drift detection F18) emit to the same surface,
// and channel integrations (Slack, Teams, email, ... F29) consume it.
//
// An alert is delivered through the outbox (AN-6): the producer enqueues an
// Alert as the JSON payload of an entry on the notification.* destination
// namespace, in the same transaction as the state change that raised it, and a
// dispatcher delivers it. This package is just the shared vocabulary — the
// destination names and the Alert payload — so producers and consumers agree.
package notify

import "time"

// Outbox destinations in the notification surface.
const (
	// DestinationExpiry carries certificate-expiration alerts (F6).
	DestinationExpiry = "notification.expiry"
	// DestinationExpiryOwner carries one separately authorized personal notice.
	DestinationExpiryOwner = "notification.expiry_owner"
	// DestinationRenewalFailure carries a failed lifecycle renewal attempt.
	DestinationRenewalFailure = "notification.renewal_failure"
	// DestinationAgentOffline carries the news that an agent that renews certificates
	// has been quiet for longer than its sites can wait.
	DestinationAgentOffline = "notification.agent_offline"
	// DestinationCertificateEnded carries the end of certificates that nobody was told
	// about before they ended, such as while the control plane was off.
	DestinationCertificateEnded = "notification.certificate_ended"
	// DestinationRenewalRecovered carries the end of a renewal incident: the
	// identity is deployed again after a failed renewal.
	DestinationRenewalRecovered = "notification.renewal_recovered"
	// DestinationCTLog carries Certificate Transparency monitoring alerts
	// (F17) — a sibling destination on the same notification surface, so the
	// same channel integrations (Slack, Teams, email, ... F29) consume both.
	DestinationCTLog = "notification.ct"
	// DestinationVerification carries endpoint verification divergence (D2):
	// the listener is not serving what was deployed. It is the first alert in
	// this product sourced from an OBSERVATION rather than from trstctl's own
	// records, which is why it can fire when every delivery receipt is green.
	DestinationVerification = "notification.verification"
	// DestinationDrift carries credential drift alerts (F18) through the same
	// notification fanout as expiry and CT monitoring.
	DestinationDrift = "notification.drift"
	// DestinationResponse carries incident-response integration alerts (CAP-REM-03)
	// through the same outbox-backed notification fanout as expiry, CT, and drift.
	DestinationResponse = "notification.response"
	// DestinationTest carries operator-requested channel test alerts.
	DestinationTest = "notification.test"
	// DestinationApproval carries dual-control approval requests. The approval
	// row and this delivery intent are committed in one PostgreSQL transaction;
	// channel delivery happens later in the bounded notification outbox worker.
	DestinationApproval = "notification.approval"
	// DestinationCAHorizon carries year-scale CA hierarchy expiry alerts (H5).
	// It is a sibling of DestinationExpiry rather than a reuse of it because the
	// two answer different questions on different clocks: expiry alerting asks
	// "renew this leaf this month", horizon alerting asks "start planning a trust
	// migration this year". Routing them separately lets an operator page on one
	// and file the other.
	DestinationCAHorizon = "notification.ca_horizon"
	// DestinationRevocation carries relay-verified CRL/OCSP freshness and
	// reachability failures (R1). It is separate so network and PKI teams can
	// route endpoint incidents independently from certificate expiry.
	DestinationRevocation = "notification.revocation"
	// DestinationOwnership carries initial and cadence-driven ownership
	// attestation requests (I1/AUD-44).
	DestinationOwnership = "notification.ownership"
	// DestinationRestoreDrill carries failed, skipped, or objective-breaching
	// disaster-recovery drill alerts (J2/AUD-54).
	DestinationRestoreDrill = "notification.restore_drill"
	// DestinationRisk carries canonical urgent-risk alerts. It is separate from
	// discovery delivery because the alert names the risk decision, while the
	// immutable discovery event remains its evidence source.
	DestinationRisk = "notification.risk"
	// DestinationHoneyToken carries the first observed use of an inert decoy.
	DestinationHoneyToken = "notification.honeytoken"
	// DestinationSecretSync carries a scoped secret sync's failed delivery of
	// a key it manages (A237-L4): its write or its delete failed for good.
	DestinationSecretSync = "notification.secret_sync" // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)
	// DestinationContainment pages tenant operators when an exact emergency
	// host stop could not be verified. It is separate from ordinary endpoint
	// verification because a compromised leaf may still be serving.
	DestinationContainment = "notification.containment"
	// DestinationAgentJob carries the end of an agent job that cannot go on
	// by itself: its result could not be recorded, or its report was set aside.
	DestinationAgentJob = "notification.agent_job"
	// DestinationComplianceReport announces a signed scheduled report on the
	// channels its schedule names (A103). The notice references the archived
	// report; it never carries the report body.
	DestinationComplianceReport = "notification.compliance_report"
	// DestinationBillingSync carries the Provider billing sync's held and
	// failed period alerts (MSP-2).
	DestinationBillingSync = "notification.billing_sync"
	// DestinationAccessReview asks a reviewer, or whom the review escalates to,
	// about rows of a recurring access review.
	DestinationAccessReview = "notification.access_review"
	// DestinationPAMCase tells the lead of a case that something it keeps changed.
	DestinationPAMCase = "notification.pam_case"
)

// Alert kinds.
const (
	// KindCertificateExpiry marks an alert raised because a certificate is
	// approaching expiry.
	KindCertificateExpiry = "certificate.expiry"
	KindRenewalFailed     = "identity.renewal_failed"
	// KindRenewalRecovered ends a renewal incident: after a failed renewal the
	// identity is deployed again, by a retried renewal or by an operator who
	// accepted the certificate it serves.
	KindRenewalRecovered = "identity.renewal_recovered"
	// KindRevokedInService means that endpoints still present certificates that were revoked
	// together with their identities, which nothing renews or replaces any more.
	KindRevokedInService = "certificate.revoked_in_service"
	// KindUnexpectedIssuance marks an alert raised because a certificate was
	// found in a CT log for a watched domain that trstctl did not expect —
	// shadow IT or rogue issuance (F17).
	KindUnexpectedIssuance = "certificate.unexpected_issuance"
	// KindCredentialDrift marks an alert raised because a credential no longer
	// matches the state the agent/control plane declared.
	KindCredentialDrift = "credential.drift" // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)
	// KindHostFileChanged says that a certificate or key file an agent installed
	// was deleted, replaced or opened to more accounts.
	KindHostFileChanged = "host.file_changed"
	// KindResponseIntegration marks an operator-dispatched incident/remediation
	// response packet for chat notification integrations.
	KindResponseIntegration = "response.integration"
	// KindNotificationChannelTest marks an operator-requested channel test.
	KindNotificationChannelTest = "notification.channel_test"
	// KindApprovalRequest marks a privileged action waiting for a distinct
	// approver. It contains routing metadata only, never credential material.
	KindApprovalRequest = "approval.requested"
	// KindEmergencyAccess marks a privileged session a named responder opened
	// without waiting for approval (A258). It goes to the approval channels,
	// so every approver hears of it, and names no credential.
	KindEmergencyAccess = "access.emergency_opened"
	// KindEmergencyRespondersChanged reports a replacement of the principals
	// who can bypass ordinary access review. It carries identities only.
	KindEmergencyRespondersChanged = "access.emergency_responders_changed"
	// KindSigningKeyStopped tells the approval channels that one person switched a
	// code-signing key off.
	KindSigningKeyStopped = "code_signing.key_stopped"
	// KindCAHorizon marks a CA authority crossing into a tighter expiry band
	// (H5). Replacing a trust anchor is a quarters-long program, so this fires
	// years ahead and again at each tightening.
	// KindEndpointVerificationFailed means a TLS handshake found a listener
	// serving something other than what was deployed (D2).
	//
	// Deliberately NOT KindCredentialDrift: that kind drives a file-repair
	// workflow keyed on a filesystem path, and a served-identity divergence has
	// no path to repair — the file is usually correct and the process never
	// reloaded it. Routing one into the other would send an operator to fix
	// something that is not broken.
	KindEndpointVerificationFailed = "endpoint.verification_failed"
	// KindEndpointUnreachable means a verification probe could not connect at
	// all. Separate from a divergence because the person who fixes a network
	// path is rarely the person who fixes a certificate.
	KindEndpointUnreachable = "endpoint.unreachable"
	KindCAHorizon           = "ca.horizon"
	// KindCAValidityCompression marks a CA authority whose remaining life is
	// shorter than the validity its leaves are supposed to receive. Issuance keeps
	// succeeding and the certificates just get quietly shorter, so this is the
	// only warning an operator gets before something downstream rejects one.
	KindCAValidityCompression = "ca.validity_compression"
	// KindRevocationHealth marks a CRL or OCSP endpoint whose signed evidence is
	// stale, nearing expiry, unreachable, or invalid.
	KindRevocationHealth       = "revocation.health"
	KindOwnershipReattestation = "ownership.reattestation_requested"
	KindOwnershipHandoff       = "ownership.handoff"
	// KindOwnershipRoleRequest asks one named person to accept the role an owner record gives them.
	KindOwnershipRoleRequest = "ownership.role_requested"
	// KindKeyCompromised tells the person who answers for a certificate, and the
	// deputy, that its private key was compromised.
	KindKeyCompromised = "certificate.key_compromised"
	// KindCompromiseDeclared tells the team's channels of one revocation for compromise.
	KindCompromiseDeclared = "compromise.declared"
	// KindEmergencyCertificate tells the team that an offline emergency certificate was used.
	KindEmergencyCertificate = "breakglass.certificate_issued"
	// KindProviderAccess tells a customer's administrators what their provider did or asks.
	KindProviderAccess = "provider.access"
	// KindSignInChanged tells the administrators that the way into the organization changed.
	KindSignInChanged = "access.sign_in_changed"
	// KindSitesHandedOver tells the person who answers for sites, and the
	// deputy, that somebody else looks after them now.
	KindSitesHandedOver       = "identity.sites_handed_over"
	KindComplianceReportReady = "compliance.report_ready"
	KindRestoreDrillFailed    = "backup.restore_drill_failed"
	KindRestoreDrillSkipped   = "backup.restore_drill_skipped"
	KindRestoreDrillObjective = "backup.restore_drill_objective_breached"
	KindUrgentRisk            = "risk.urgent"
	// KindSessionRiskAlert (A275): a command in a privileged session matched
	// an alert rule of its access template; the alert links the recording.
	KindSessionRiskAlert = "pam.session.risk"
	// KindRecordingIncomplete means a signed privileged-session manifest has
	// no final chunk, so its end cannot be treated as complete evidence.
	KindRecordingIncomplete = "pam.recording.incomplete"
	// KindCheckoutRotationBlocked (A261-L2): a vaulted account's check-out
	// passed its deadline and the rotation that retires its revealed
	// credential could not be queued, so that credential still signs in.
	KindCheckoutRotationBlocked = "pam.checkout.rotation_blocked"
	// KindSessionAccountRotationBlocked (A273-O4): a web console session
	// ended and the rotation of the account its gateway signed in as could
	// not be queued, so that password still signs in.
	KindSessionAccountRotationBlocked = "pam.session.account_rotation_blocked"
	KindHoneyTokenTriggered           = "honeytoken.triggered"
	// KindHoneyTokenWatchGap (Q6-L10): the watcher cannot read a decoy login,
	// so a use of the bait is not seen until it can.
	KindHoneyTokenWatchGap        = "honeytoken.watch_gap"
	KindEndpointContainmentFailed = "endpoint.containment_failed"
	// KindAgentResultNotRecorded means a host finished a job and the control
	// plane could not record its result, so the job was ended.
	KindAgentResultNotRecorded = "agent.result_not_recorded"
	// KindHeldKeyNotProven means a host was asked to prove that it holds the key of a
	// certificate it reported, and did not: nothing was signed for it.
	KindHeldKeyNotProven = "agent.held_key_not_proven"
	// KindAgentKeyReused means that two holders of one agent key asked to renew.
	KindAgentKeyReused = "agent.key_in_two_places"
	// KindAgentOffline means an agent that renews certificates has been quiet for longer
	// than its sites can wait.
	KindAgentOffline = "agent.offline"
	// KindValidationRecordLeft means a domain validation TXT record that
	// trstctl made could not be removed for a day.
	KindValidationRecordLeft = "dns.validation_record_left"
	// KindRevocationRefused means a CA refused to revoke a certificate, which
	// is still trusted.
	KindRevocationRefused = "certificate.revocation_refused"
	// KindCertificateEnded means certificates in service ended without a warning before.
	KindCertificateEnded = "certificate.ended"
	// KindDeliveryFailed means a new certificate did not reach its destination.
	KindDeliveryFailed = "identity.delivery_failed"
	// KindCAReplacement means a CA moved a renewal window forward.
	KindCAReplacement = "certificate.ca_replacement"
	// KindScopedSyncDeliveryFailed (A237-L4): a scoped secret sync could not
	// write or delete a destination key it manages.
	KindScopedSyncDeliveryFailed = "secret.scoped_sync.delivery_failed" // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)
	// KindSecretChangedOutside means somebody changed, at its target, a secret that a
	// scoped sync keeps there.
	KindSecretChangedOutside = "secret.changed_outside" // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)
	// KindTargetRefuses means a cloud account or another target has refused the same
	// work three times; trstctl goes on trying.
	KindTargetRefuses = "target.refused"
	// KindBillingSyncHeld and KindBillingSyncFailed (MSP-2): a customer's
	// usage period was not sent to a billing target because it cannot be
	// signed, or its delivery failed for good.
	KindBillingSyncHeld   = "billing_sync.held"
	KindBillingSyncFailed = "billing_sync.failed"
	// KindPSATicketFailed (MSP-3): opening, noting or closing a customer's
	// PSA ticket failed for good.
	KindPSATicketFailed = "psa_ticket.failed"
	// KindCMDBConflict says that a ServiceNow record needs a person: somebody
	// changed a field that trstctl writes, or the record is doubled or gone.
	KindCMDBConflict = "cmdb.sync_conflict"
	// KindPolicyDrift says that a setting differs from the release of a center,
	// or that the exemption of one has ended.
	KindPolicyDrift = "policy_fleet.drift"
	// KindChannelFailing says that a notification channel has failed several times in a
	// row. It goes out through the other channels of the installation, since the failing
	// one cannot carry it.
	KindChannelFailing = "notification.channel_failing"
	// KindAccessReviewWaiting tells one person which access review rows or
	// exceptions wait for them.
	KindAccessReviewWaiting = "access.review_waiting"
	// KindCaseHoldEnded tells one person that a legal hold that their work relies
	// on was ended somewhere else. It names no case, session or person.
	KindCaseHoldEnded = "access.hold_ended"
)

// Alert severity tiers. Low is the safe fallback tier for unknown or missing
// severity values; informational is accepted as the certctl-compatible spelling.
const (
	AlertSeverityLow           = "low"
	AlertSeverityInformational = "informational"
	AlertSeverityWarning       = "warning"
	AlertSeverityCritical      = "critical"
)

// Alert is one operational alert on the notification surface — the JSON payload
// of a notification.* outbox entry.
type AlertRecipient struct {
	Kind        string   `json:"kind"`
	Subject     string   `json:"subject"`
	DisplayName string   `json:"display_name,omitempty"`
	Email       string   `json:"email,omitempty"`
	Roles       []string `json:"roles,omitempty"`
}

type Alert struct {
	Kind     string `json:"kind"`
	TenantID string `json:"tenant_id"`
	// OperationID is the durable receiver identity for operator-triggered alerts.
	// It is namespaced and derived from the API idempotency key, so two distinct
	// commands with identical human-readable text do not collapse at PagerDuty or
	// OpsGenie. RequestBinding is a non-secret digest of the authenticated caller
	// and canonical command retained in the outbox payload after response-cache GC.
	OperationID          string `json:"operation_id,omitempty"`
	RequestBinding       string `json:"request_binding,omitempty"`
	CredentialConfigured bool   `json:"credential_configured,omitempty"`
	CertificateID        string `json:"certificate_id,omitempty"`
	IdentityID           string `json:"identity_id,omitempty"`
	// These fields identify historical completed deployment evidence captured
	// with a renewal failure. NotAfter refers to that certificate, not a probe.
	CertificateFingerprint string     `json:"certificate_fingerprint,omitempty"`
	DeploymentReceiptID    string     `json:"deployment_receipt_id,omitempty"`
	DeploymentRecordedAt   *time.Time `json:"deployment_recorded_at,omitempty"`
	RotationRunID          string     `json:"rotation_run_id,omitempty"`
	// SessionID and RecordingPath name a privileged session and the console
	// page that opens its recording (A275).
	SessionID      string `json:"session_id,omitempty"`
	RecordingPath  string `json:"recording_path,omitempty"`
	FinalReceived  *bool  `json:"final_received,omitempty"`
	RenewalJobID   int64  `json:"renewal_job_id,omitempty"`
	RenewalAttempt int    `json:"renewal_attempt,omitempty"`
	Subject        string `json:"subject,omitempty"`
	// Headline replaces the first words of the alert's kind where they would say
	// the wrong thing.
	Headline string `json:"headline,omitempty"`
	Serial   string `json:"serial,omitempty"`
	// Place is where the certificate is deployed, when trstctl knows.
	Place string `json:"place,omitempty"`
	// LinkBase is the public address of the console, set by the dispatcher for one
	// delivery. It is never stored or sent on.
	LinkBase string `json:"-"`
	// Link leads to the page to act on, IdentityName is what the identity is called, and
	// References are the IDs behind the names in the texts. All three are set for one
	// delivery, never stored.
	Link               string           `json:"link,omitempty"`
	IdentityName       string           `json:"-"`
	References         []AlertReference `json:"references,omitempty"`
	NotAfter           time.Time        `json:"not_after,omitempty"`
	Detail             string           `json:"detail,omitempty"`
	Severity           string           `json:"severity,omitempty"`
	RoutingPolicyID    string           `json:"routing_policy_id,omitempty"`
	TargetChannel      string           `json:"target_channel,omitempty"`
	TestChannelBinding string           `json:"test_channel_binding,omitempty"`
	ThresholdDays      *int             `json:"threshold_days,omitempty"`
	OwnerID            string           `json:"owner_id,omitempty"`
	// MoreOwnerIDs are further owners whose names are in what the alert is about.
	MoreOwnerIDs []string `json:"more_owner_ids,omitempty"`
	OwnerName    string   `json:"owner_name,omitempty"`
	OwnerEmail   string   `json:"owner_email,omitempty"`
	// OwnerAddresses are filled in as the notice is sent: the addresses of the owner that a
	// mail channel adds to its list. They are never stored or serialized.
	OwnerAddresses       []string         `json:"-"`
	EscalationRecipients []AlertRecipient `json:"escalation_recipients,omitempty"`
	// Recipient names the one person the alert is addressed to (A258-L2: an
	// approver notified by name). Only a channel that addresses people
	// (RecipientChannel) delivers it, to that person alone; routing policy
	// does not widen it.
	Recipient *AlertRecipient `json:"recipient,omitempty"`
	Response  *ExpiryRequest  `json:"expiry_response,omitempty"`

	// CA calendar fields (H5), set only on KindCAHorizon and
	// KindCAValidityCompression. AuthorityID names the CA rather than a
	// certificate; HorizonMonths is the band crossed (36/24/12/6/3, or 0 for an
	// authority already past its expiry); RenewBy is the date after which leaves
	// under this authority stop receiving their full validity; and
	// DependentCertificates says how much of the estate sits behind the anchor,
	// so the alert carries blast radius instead of naming a CA in isolation.
	// Endpoint verification fields (D2), set only on the endpoint kinds.
	// EndpointAddress is the host:port that was handshaked; Vantage says
	// whether the serving host itself or a network relay observed it; Mismatch
	// names the divergence class. LastGoodAt is what turns an alert into a
	// judgment of severity — an endpoint that was good an hour ago and one
	// that has never once served correctly are different incidents.
	EndpointAddress string    `json:"endpoint_address,omitempty"`
	Vantage         string    `json:"vantage,omitempty"`
	Mismatch        string    `json:"mismatch,omitempty"`
	LastGoodAt      time.Time `json:"last_good_at,omitempty"`

	AuthorityID           string    `json:"authority_id,omitempty"`
	AuthorityKind         string    `json:"authority_kind,omitempty"`
	HorizonMonths         *int      `json:"horizon_months,omitempty"`
	RenewBy               time.Time `json:"renew_by,omitempty"`
	DependentCertificates *int      `json:"dependent_certificates,omitempty"`

	// Report identifies the signed scheduled report a KindComplianceReportReady
	// notice announces (A103).
	Report *AlertReport `json:"report,omitempty"`

	// PoweredBy is "Powered by trstctl" when the tenant's brand is a
	// white-label brand and empty otherwise (MSP-1). The dispatcher sets it
	// from the tenant's resolved brand on every delivery, over whatever the
	// payload carried: Slack and Teams messages show it as a line, an email
	// as its first line, and a webhook's JSON carries it as powered_by.
	PoweredBy string `json:"powered_by,omitempty"`
}

// AlertReport references one signed scheduled report. It never carries the
// report body: a receiver downloads it at DownloadPath with its own
// credentials and checks it against ArtifactSHA256.
type AlertReport struct {
	ScheduleID     string    `json:"schedule_id"`
	ScheduleName   string    `json:"schedule_name"`
	RunID          string    `json:"run_id"`
	Framework      string    `json:"framework"`
	ReportType     string    `json:"report_type"`
	DueAt          time.Time `json:"due_at"`
	ArtifactSHA256 string    `json:"artifact_sha256"`
	DownloadPath   string    `json:"download_path"`
}
