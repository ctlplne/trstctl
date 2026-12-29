// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"fmt"
	"sort"
)

// ProductionPrivacyEventSchema is one immutable payload vocabulary coordinate.
// Event type alone is not a schema: producers must bump SchemaVersion whenever
// they add, remove, or reshape a payload field.
type ProductionPrivacyEventSchema struct {
	EventType     string
	SchemaVersion int
}

type productionPrivacyEventPolicy struct {
	ProductionPrivacyEventSchema
	Policy PrivacyEventPolicy
}

func catalogPrivacyRule(path string, mode PrivacyFieldMode) PrivacyFieldRule {
	return PrivacyFieldRule{Path: path, Mode: mode}
}

func catalogPrivacyPolicy(shape PrivacyPayloadShape, rules ...PrivacyFieldRule) PrivacyEventPolicy {
	return PrivacyEventPolicy{Rules: rules, PayloadShape: shape}
}

// coreProductionPrivacyEventCatalog owns the non-projector core vocabulary.
// Projector payloads register beside their concrete decoder types; keeping this
// leaf catalog in events avoids an events -> projections import cycle. The EE
// vocabulary has a separate root-ee catalog, loaded only by the full binary.
var coreProductionPrivacyEventCatalog = func() []productionPrivacyEventPolicy {
	const (
		exact  = PrivacyFieldIdentityExact
		token  = PrivacyFieldSubjectToken
		clear  = PrivacyFieldFreeTextClear
		jsonID = PrivacyFieldJSONIdentityValues
		opaque = PrivacyFieldOpaqueExact
	)
	entry := func(eventType string, rules ...PrivacyFieldRule) productionPrivacyEventPolicy {
		shape, ok := coreProductionPrivacyPayloadShape(eventType)
		if !ok {
			panic(fmt.Sprintf("events: core privacy catalog entry %s has no independent payload shape", eventType))
		}
		return productionPrivacyEventPolicy{
			ProductionPrivacyEventSchema: ProductionPrivacyEventSchema{
				EventType: eventType, SchemaVersion: DefaultSchemaVersion,
			},
			Policy: catalogPrivacyPolicy(shape, rules...),
		}
	}
	rejectingEntry := func(eventType string) productionPrivacyEventPolicy {
		shape, ok := coreProductionPrivacyPayloadShape(eventType)
		if !ok {
			panic(fmt.Sprintf("events: rejecting core privacy catalog entry %s has no independent payload shape", eventType))
		}
		return productionPrivacyEventPolicy{
			ProductionPrivacyEventSchema: ProductionPrivacyEventSchema{
				EventType: eventType, SchemaVersion: DefaultSchemaVersion,
			},
			Policy: PrivacyEventPolicy{PayloadShape: shape, RejectSubjectData: true},
		}
	}
	estDecision := func(eventType string) productionPrivacyEventPolicy {
		return entry(eventType,
			catalogPrivacyRule("/op", opaque), catalogPrivacyRule("/decision", opaque),
			catalogPrivacyRule("/reason", clear), catalogPrivacyRule("/profile", opaque))
	}
	catalog := []productionPrivacyEventPolicy{
		// The root attestation covers every genesis field. Privacy rewrite must
		// refuse the signed artifact instead of silently breaking its signature.
		rejectingEntry("nhi.algorithm.genesis"),
		rejectingEntry("nhi.delegation.applied"),
		rejectingEntry("nhi.recovery.policy.configured"),
		rejectingEntry("nhi.recovery.successor.prepared"),
		rejectingEntry("nhi.recovery.recorded"),
		rejectingEntry("nhi.recovery.proof.issued"),
		rejectingEntry("nhi.kem.rewrap.recorded"),
		rejectingEntry("nhi.kem.rewrap.requested"),
		rejectingEntry("nhi.kem.data_key.registered"),
		rejectingEntry("nhi.kem.data_key.rewrapped"),
		rejectingEntry("nhi.kem.rewrap.stage_completed"),
		rejectingEntry("nhi.issuer.authority.registered"),
		rejectingEntry("nhi.federation.bridge.imported"),
		// Rewriting a root key or authentication reference would change signer
		// trust authority without the matching independent signer floor.
		rejectingEntry("agent.root_anchor.registered"),
		rejectingEntry("agent.root_anchor.unprovisioned"),
		// Rewriting an attestor's key or method would change what the signer
		// accepts as attestation evidence without its independent floor.
		rejectingEntry("agent.attestor.registered"),
		entry("acme.account.upserted",
			catalogPrivacyRule("/seq", opaque), catalogPrivacyRule("/id", opaque),
			catalogPrivacyRule("/url", opaque), catalogPrivacyRule("/jwk", opaque),
			catalogPrivacyRule("/contact/*", token), catalogPrivacyRule("/status", opaque),
			catalogPrivacyRule("/eab_key_id", opaque)),
		entry("acme.ari.early_renewal_marked", catalogPrivacyRule("/cert_id", opaque)),
		entry("acme.certificate.issued",
			catalogPrivacyRule("/seq", opaque), catalogPrivacyRule("/order_id", opaque),
			catalogPrivacyRule("/cert_id", opaque), catalogPrivacyRule("/certificate_pem", opaque),
			catalogPrivacyRule("/ari_cert_id", opaque), catalogPrivacyRule("/not_before", opaque),
			catalogPrivacyRule("/not_after", opaque), catalogPrivacyRule("/fingerprint", opaque),
			catalogPrivacyRule("/issued/account_url", opaque), catalogPrivacyRule("/issued/key_thumb", opaque),
			catalogPrivacyRule("/issued/serial", opaque), catalogPrivacyRule("/issued/cert_id", opaque)),
		entry("acme.certificate.revoked",
			catalogPrivacyRule("/fingerprint", opaque), catalogPrivacyRule("/serial", opaque),
			catalogPrivacyRule("/reason", opaque), catalogPrivacyRule("/at", opaque)),
		entry("acme.challenge.validated",
			catalogPrivacyRule("/challenge_id", opaque), catalogPrivacyRule("/authz_id", opaque),
			catalogPrivacyRule("/order_id", opaque), catalogPrivacyRule("/challenge_status", opaque),
			catalogPrivacyRule("/authz_status", opaque), catalogPrivacyRule("/order_status", opaque),
			catalogPrivacyRule("/attested_key_sha256", opaque),
			catalogPrivacyRule("/device_attestation/format", opaque), catalogPrivacyRule("/device_attestation/credential", opaque),
			catalogPrivacyRule("/device_attestation/binding", opaque), catalogPrivacyRule("/device_attestation/public_key_sha256", opaque),
			catalogPrivacyRule("/device_attestation/attestation_certificate_sha256", opaque),
			catalogPrivacyRule("/device_attestation/trusted_roots_sha256", opaque), catalogPrivacyRule("/device_attestation/verified_at", opaque),
			catalogPrivacyRule("/factory_birth/batch_id", opaque), catalogPrivacyRule("/factory_birth/serial", opaque),
			catalogPrivacyRule("/factory_birth/public_key_der", opaque)),
		entry("acme.dns01.plugin.presented",
			catalogPrivacyRule("/provider", opaque), catalogPrivacyRule("/record_name", token),
			catalogPrivacyRule("/detail", opaque)),
		entry("acme.dns01.plugin.cleaned",
			catalogPrivacyRule("/provider", opaque), catalogPrivacyRule("/record_name", token),
			catalogPrivacyRule("/detail", opaque)),
		entry("acme.dns01.plugin.denied",
			catalogPrivacyRule("/provider", opaque), catalogPrivacyRule("/record_name", token),
			catalogPrivacyRule("/detail", opaque)),
		entry("acme.dns01.plugin.failed",
			catalogPrivacyRule("/provider", opaque), catalogPrivacyRule("/record_name", token),
			catalogPrivacyRule("/detail", opaque)),
		entry("acme.eab.credential_rotated",
			catalogPrivacyRule("/key_id", opaque), catalogPrivacyRule("/predecessor_key_id", opaque),
			catalogPrivacyRule("/hmac_key_ref", opaque), catalogPrivacyRule("/allowed_identifiers/*", token),
			catalogPrivacyRule("/max_orders", opaque), catalogPrivacyRule("/not_after", opaque),
			catalogPrivacyRule("/profile", opaque), catalogPrivacyRule("/rotated_at", opaque)),
		entry("acme.email_reply.refused",
			catalogPrivacyRule("/outcome", clear), catalogPrivacyRule("/from_domain", token),
			catalogPrivacyRule("/challenge_id", opaque)),
		entry("acme.eab.order_denied",
			catalogPrivacyRule("/account_url", opaque), catalogPrivacyRule("/eab_key_id", opaque),
			catalogPrivacyRule("/identifiers/*", token), catalogPrivacyRule("/reason", clear)),
		entry("acme.eab.policy_updated",
			catalogPrivacyRule("/key_id", opaque), catalogPrivacyRule("/allowed_identifiers/*", token),
			catalogPrivacyRule("/max_orders", opaque), catalogPrivacyRule("/not_after", opaque),
			catalogPrivacyRule("/profile", opaque)),
		entry("acme.eab.disabled",
			catalogPrivacyRule("/key_id", opaque), catalogPrivacyRule("/disabled", opaque)),
		entry("acme.order.created",
			catalogPrivacyRule("/seq", opaque),
			catalogPrivacyRule("/order/id", opaque), catalogPrivacyRule("/order/account_url", opaque),
			catalogPrivacyRule("/order/issuance_key", opaque),
			catalogPrivacyRule("/order/domains/*", token), catalogPrivacyRule("/order/authz_ids/*", opaque),
			catalogPrivacyRule("/order/status", opaque), catalogPrivacyRule("/order/auth_mode", opaque),
			catalogPrivacyRule("/order/cert_id", opaque), catalogPrivacyRule("/order/replaces", opaque),
			catalogPrivacyRule("/order/profile", opaque),
			catalogPrivacyRule("/order/attested_key_sha256", opaque), catalogPrivacyRule("/order/created_at", opaque),
			catalogPrivacyRule("/authorizations/*/id", opaque), catalogPrivacyRule("/authorizations/*/order_id", opaque),
			catalogPrivacyRule("/authorizations/*/domain", token), catalogPrivacyRule("/authorizations/*/status", opaque),
			catalogPrivacyRule("/authorizations/*/created_at", opaque),
			catalogPrivacyRule("/authorizations/*/challenges/*/id", opaque),
			catalogPrivacyRule("/authorizations/*/challenges/*/type", opaque),
			catalogPrivacyRule("/authorizations/*/challenges/*/token", opaque),
			catalogPrivacyRule("/authorizations/*/challenges/*/status", opaque),
			catalogPrivacyRule("/authorizations/*/challenges/*/authz_id", opaque),
			// P15: an email order's identifier type, and the digests (never the
			// values) and Message-ID of its email-reply-00 challenges.
			catalogPrivacyRule("/order/identifier_type", opaque), catalogPrivacyRule("/authorizations/*/identifier_type", opaque),
			catalogPrivacyRule("/authorizations/*/challenges/*/email_token_part1_sha256", opaque),
			catalogPrivacyRule("/authorizations/*/challenges/*/email_response_sha256", opaque),
			catalogPrivacyRule("/authorizations/*/challenges/*/email_message_id", opaque)),
		// These canonical bytes carry an agent signature. Rewriting a name
		// inside the statement would destroy the evidence; subject erasure
		// must refuse this payload rather than silently invalidate it.
		rejectingEntry("agent.job.receipt.reconciled"),
		entry("agent.job.receipt.conflict",
			catalogPrivacyRule("/agent", exact), catalogPrivacyRule("/job_id", opaque),
			catalogPrivacyRule("/attempt", opaque), catalogPrivacyRule("/reason", opaque)),
		entry("agent.jobs.claimed", catalogPrivacyRule("/agent", exact),
			catalogPrivacyRule("/count", opaque), catalogPrivacyRule("/kinds/*", opaque)),
		entry("agent.jobs.role_refused", catalogPrivacyRule("/agent", exact),
			catalogPrivacyRule("/roles/*", opaque), catalogPrivacyRule("/refused_kinds/*", opaque)),
		entry("agent.jobs.envelope_refused", catalogPrivacyRule("/agent", exact),
			catalogPrivacyRule("/job_id", opaque), catalogPrivacyRule("/kind", opaque)),
		entry("agent.jobs.csr_signed", catalogPrivacyRule("/agent", exact),
			catalogPrivacyRule("/job_id", opaque), catalogPrivacyRule("/names/*", token), catalogPrivacyRule("/fingerprint", opaque),
			catalogPrivacyRule("/old_certificate_checked_against", token)),
		entry("agent.jobs.key_proof_refused", catalogPrivacyRule("/agent", exact), catalogPrivacyRule("/job_id", opaque),
			catalogPrivacyRule("/identity_id", opaque), catalogPrivacyRule("/fingerprint", opaque), catalogPrivacyRule("/reason", clear)),
		entry("agent.cert.key_reused", catalogPrivacyRule("/agent", exact), catalogPrivacyRule("/serial", opaque),
			catalogPrivacyRule("/fingerprint", opaque), catalogPrivacyRule("/successor_serial", opaque)),
		entry("agent.jobs.signed_result_recovered", catalogPrivacyRule("/agent", exact),
			catalogPrivacyRule("/job_id", opaque), catalogPrivacyRule("/fingerprint", opaque)),
		entry("agent.gateway.server_certificate_signed", catalogPrivacyRule("/agent", exact),
			catalogPrivacyRule("/hosts/*", token)),
		entry("agent.gateway.session_key_certified", catalogPrivacyRule("/agent", exact),
			catalogPrivacyRule("/job_id", opaque), catalogPrivacyRule("/attempt", opaque)),
		entry("agent.job.credential.redeemed", catalogPrivacyRule("/agent", exact),
			catalogPrivacyRule("/job_id", opaque), catalogPrivacyRule("/attempt", opaque),
			catalogPrivacyRule("/audit_ref", opaque), catalogPrivacyRule("/ref_names/*", token)),
		entry("agent.job.credential.redemption_refused", catalogPrivacyRule("/agent", exact),
			catalogPrivacyRule("/job_id", opaque), catalogPrivacyRule("/attempt", opaque), catalogPrivacyRule("/reason", opaque)),
		entry("agent.job.receipt.rejected", catalogPrivacyRule("/agent", exact),
			catalogPrivacyRule("/job_id", opaque), catalogPrivacyRule("/outcome", opaque),
			catalogPrivacyRule("/reason", opaque), catalogPrivacyRule("/agent_fingerprint", opaque)),
		// The statement and signature are one immutable proof. Subject erasure
		// may not rewrite this signed payload and pretend the signature survived.
		rejectingEntry("agent.job.executed"),
		rejectingEntry("agent.job.failed"),
		// A job that ended without its host's report: its agent left, a person ended it, or the
		// agent set its report aside. It carries closed reasons and the operator's own words.
		entry("agent.job.ended", catalogPrivacyRule("/agent", exact), catalogPrivacyRule("/agent_id", exact),
			catalogPrivacyRule("/job_id", opaque), catalogPrivacyRule("/jobs", opaque), catalogPrivacyRule("/kind", opaque),
			catalogPrivacyRule("/reason", clear), catalogPrivacyRule("/operator_reason", clear), catalogPrivacyRule("/actor", exact)),
		entry("spiffe.workload.svid_issued_via_agent", catalogPrivacyRule("/agent", exact),
			catalogPrivacyRule("/node", token), catalogPrivacyRule("/selectors/*", token),
			catalogPrivacyRule("/x509", opaque), catalogPrivacyRule("/jwt", opaque)),
		entry("agent.identity.issued",
			catalogPrivacyRule("/agent_id", exact), catalogPrivacyRule("/credential_id", opaque),
			catalogPrivacyRule("/subject", token)),
		entry("agent.identity.refused",
			catalogPrivacyRule("/agent_id", exact), catalogPrivacyRule("/reason", clear)),
		entry("agent.identity.revoked",
			catalogPrivacyRule("/agent_id", exact), catalogPrivacyRule("/credentials", opaque)),
		entry("ai.query.answered",
			catalogPrivacyRule("/subject", token), catalogPrivacyRule("/rows", opaque),
			catalogPrivacyRule("/citations", opaque), catalogPrivacyRule("/grounded", opaque)),
		// A248: a drafted change set records the model, the request's digest and
		// the draft's digests — never the request text or the set's values.
		entry("ai.change_set.drafted",
			catalogPrivacyRule("/model", opaque), catalogPrivacyRule("/request_sha256", opaque),
			catalogPrivacyRule("/change_set_digest", opaque), catalogPrivacyRule("/plan_digest", opaque),
			catalogPrivacyRule("/refused", opaque)),
		entry("attestation.bound",
			catalogPrivacyRule("/attestation_id", opaque), catalogPrivacyRule("/credential_id", opaque),
			catalogPrivacyRule("/method", opaque)),
		entry("attestation.rejected",
			catalogPrivacyRule("/method", opaque), catalogPrivacyRule("/error", clear),
			catalogPrivacyRule("/reference", opaque)),
		entry("attestation.verified",
			catalogPrivacyRule("/id", opaque), catalogPrivacyRule("/method", opaque),
			catalogPrivacyRule("/subject", token), catalogPrivacyRule("/selectors/*", token),
			catalogPrivacyRule("/claims", jsonID), catalogPrivacyRule("/verified_at", opaque),
			catalogPrivacyRule("/trust_source", opaque)),
		entry("auth.rejected", catalogPrivacyRule("/method", opaque), catalogPrivacyRule("/issuer", opaque),
			catalogPrivacyRule("/subject", token), catalogPrivacyRule("/claim", opaque),
			catalogPrivacyRule("/reference", opaque)),
		entry("auth.session.issued",
			catalogPrivacyRule("/method", opaque), catalogPrivacyRule("/principal", exact),
			catalogPrivacyRule("/scopes", opaque)),
		entry("breakglass.admin_login",
			catalogPrivacyRule("/actor_id", exact), catalogPrivacyRule("/outcome", opaque)),
		entry("ca.authority.horizon_alerted",
			catalogPrivacyRule("/ca_authority_id", opaque), catalogPrivacyRule("/common_name", token),
			catalogPrivacyRule("/kind", opaque), catalogPrivacyRule("/not_after", opaque),
			catalogPrivacyRule("/horizon_months", opaque), catalogPrivacyRule("/months_remaining", opaque),
			catalogPrivacyRule("/renew_by", opaque), catalogPrivacyRule("/validity_compressed", opaque),
			catalogPrivacyRule("/dependent_certificates", opaque)),
		entry("ca.intermediate_csr.sign_requested",
			catalogPrivacyRule("/ca_id", opaque), catalogPrivacyRule("/ceremony_id", opaque),
			catalogPrivacyRule("/csr_sha256", opaque)),
		entry("ca.intermediate_csr.issued",
			catalogPrivacyRule("/ca_id", opaque), catalogPrivacyRule("/ceremony_id", opaque),
			catalogPrivacyRule("/csr_sha256", opaque), catalogPrivacyRule("/signer_handle", opaque),
			catalogPrivacyRule("/offline_root", opaque), catalogPrivacyRule("/serial", opaque),
			catalogPrivacyRule("/subject", token), catalogPrivacyRule("/id", opaque),
			catalogPrivacyRule("/fingerprint", opaque), catalogPrivacyRule("/certificate_der", opaque),
			catalogPrivacyRule("/standing_approval_id", opaque)),
		entry("certificate.expiring",
			catalogPrivacyRule("/certificate_id", opaque), catalogPrivacyRule("/serial", opaque),
			catalogPrivacyRule("/not_after", opaque)),
		entry("broker.agent_identity.task_bound",
			catalogPrivacyRule("/agent_id", exact), catalogPrivacyRule("/credential_id", opaque),
			catalogPrivacyRule("/task_envelope_digest", opaque)),
		entry("pam.terminal.opened",
			catalogPrivacyRule("/session_id", opaque), catalogPrivacyRule("/terminal_id", opaque),
			catalogPrivacyRule("/principal", exact)),
		entry("pam.terminal.closed",
			catalogPrivacyRule("/session_id", opaque), catalogPrivacyRule("/terminal_id", opaque),
			catalogPrivacyRule("/principal", exact)),
		entry("codesign.keyless.refused",
			catalogPrivacyRule("/principal", exact), catalogPrivacyRule("/reason", clear),
			catalogPrivacyRule("/claimed_san", token), catalogPrivacyRule("/verified_san", token)),
		entry("codesign.keyless.signed",
			catalogPrivacyRule("/principal", exact), catalogPrivacyRule("/fulcio_san", token),
			catalogPrivacyRule("/fulcio_issuer", opaque), catalogPrivacyRule("/artifact_type", opaque),
			catalogPrivacyRule("/repository_owner_id", token), catalogPrivacyRule("/repository_id", token)),
		entry("codesign.refused",
			catalogPrivacyRule("/principal", exact), catalogPrivacyRule("/key", opaque),
			catalogPrivacyRule("/reason", clear)),
		entry("codesign.signed",
			catalogPrivacyRule("/principal", exact), catalogPrivacyRule("/key", opaque),
			catalogPrivacyRule("/artifact_type", opaque), catalogPrivacyRule("/digest", opaque),
			catalogPrivacyRule("/operation_id", opaque), catalogPrivacyRule("/artifact_name", clear),
			catalogPrivacyRule("/certificate_serial", opaque), catalogPrivacyRule("/approved_by/*", exact)),
		// P9: a certificate request signed by a managed code-signing key.
		entry("codesign.csr_signed",
			catalogPrivacyRule("/principal", exact), catalogPrivacyRule("/key", opaque),
			catalogPrivacyRule("/csr_sha256", opaque)),
		// A step of getting a key's certificate in one command: the signed request or the issued chain.
		entry("codesign.issuance_step",
			catalogPrivacyRule("/principal", exact), catalogPrivacyRule("/key", opaque),
			catalogPrivacyRule("/step", opaque), catalogPrivacyRule("/pem", opaque)),
		// WASM plugin evidence (AN-2): the CA and connector plugin managers append
		// these for every plugin issue/deploy outcome; under the production gate an
		// unregistered type is refused and the evidence silently never lands.
		entry("ca.plugin_issued", catalogPrivacyRule("/plugin", opaque), catalogPrivacyRule("/detail", clear)),
		entry("ca.plugin_failed", catalogPrivacyRule("/plugin", opaque), catalogPrivacyRule("/detail", clear)),
		entry("ca.plugin_denied", catalogPrivacyRule("/plugin", opaque), catalogPrivacyRule("/detail", clear)),
		entry("connector.plugin_deployed",
			catalogPrivacyRule("/connector", opaque), catalogPrivacyRule("/target", token),
			catalogPrivacyRule("/fingerprint", opaque), catalogPrivacyRule("/detail", clear)),
		entry("connector.plugin_failed",
			catalogPrivacyRule("/connector", opaque), catalogPrivacyRule("/target", token),
			catalogPrivacyRule("/fingerprint", opaque), catalogPrivacyRule("/detail", clear)),
		entry("connector.plugin_denied",
			catalogPrivacyRule("/connector", opaque), catalogPrivacyRule("/target", token),
			catalogPrivacyRule("/fingerprint", opaque), catalogPrivacyRule("/detail", clear)),
		entry("connector.host_retry.requested",
			catalogPrivacyRule("/receipt_id", opaque), catalogPrivacyRule("/identity_id", opaque),
			catalogPrivacyRule("/target_id", opaque), catalogPrivacyRule("/target_revision", opaque),
			catalogPrivacyRule("/fingerprint", opaque), catalogPrivacyRule("/attempt", opaque)),
		entry("connector.rollback.requested",
			catalogPrivacyRule("/connector", opaque), catalogPrivacyRule("/target", token),
			catalogPrivacyRule("/target_id", opaque), catalogPrivacyRule("/identity_id", opaque),
			catalogPrivacyRule("/target_config", jsonID),
			catalogPrivacyRule("/predecessor_fingerprint", opaque), catalogPrivacyRule("/predecessor_serial", opaque),
			catalogPrivacyRule("/successor_fingerprint", opaque), catalogPrivacyRule("/reason", clear),
			catalogPrivacyRule("/requested_by", exact), catalogPrivacyRule("/required_agent_id", opaque),
			catalogPrivacyRule("/required_agent_role", opaque)),
		entry("endpoint.containment.requested",
			catalogPrivacyRule("/target_id", opaque), catalogPrivacyRule("/target_revision", opaque),
			catalogPrivacyRule("/identity_id", opaque), catalogPrivacyRule("/expected_fingerprint", opaque),
			catalogPrivacyRule("/required_agent_id", opaque), catalogPrivacyRule("/reason", clear),
			catalogPrivacyRule("/requested_by", exact), catalogPrivacyRule("/outbox_id", opaque)),
		entry("connector.takedown.requested",
			catalogPrivacyRule("/connector", opaque), catalogPrivacyRule("/target", token),
			catalogPrivacyRule("/target_id", opaque), catalogPrivacyRule("/target_revision", opaque),
			catalogPrivacyRule("/identity_id", opaque), catalogPrivacyRule("/fingerprint", opaque),
			catalogPrivacyRule("/target_config", jsonID), catalogPrivacyRule("/reason", clear),
			catalogPrivacyRule("/requested_by", exact), catalogPrivacyRule("/idempotency_key", opaque),
			catalogPrivacyRule("/outbox_id", opaque), catalogPrivacyRule("/receipt_id", opaque)),
		entry("endpoint.purge.requested",
			catalogPrivacyRule("/target_id", opaque), catalogPrivacyRule("/target_revision", opaque),
			catalogPrivacyRule("/identity_id", opaque), catalogPrivacyRule("/expected_fingerprint", opaque),
			catalogPrivacyRule("/required_agent_id", opaque), catalogPrivacyRule("/connector", opaque),
			catalogPrivacyRule("/target", token), catalogPrivacyRule("/target_config", jsonID),
			catalogPrivacyRule("/reason", clear), catalogPrivacyRule("/requested_by", exact),
			catalogPrivacyRule("/idempotency_key", opaque), catalogPrivacyRule("/outbox_id", opaque),
			catalogPrivacyRule("/receipt_id", opaque)),
		entry("ct.submission.delivered",
			catalogPrivacyRule("/capability", opaque), catalogPrivacyRule("/submission_id", opaque),
			catalogPrivacyRule("/log_url", opaque), catalogPrivacyRule("/entry_type", opaque),
			catalogPrivacyRule("/leaf_sha256_fingerprint", opaque), catalogPrivacyRule("/subject", token),
			catalogPrivacyRule("/serial_number", opaque), catalogPrivacyRule("/delivered_at", opaque)),
		entry("ct.submission.queued",
			catalogPrivacyRule("/capability", opaque), catalogPrivacyRule("/requested_by", exact),
			catalogPrivacyRule("/queued_at", opaque), catalogPrivacyRule("/submission_ids", opaque),
			catalogPrivacyRule("/outbox_keys", opaque), catalogPrivacyRule("/logs", opaque),
			catalogPrivacyRule("/fingerprints", opaque),
			catalogPrivacyRule("/payloads/*/capability", opaque),
			catalogPrivacyRule("/payloads/*/submission_id", opaque),
			catalogPrivacyRule("/payloads/*/log_url", opaque),
			catalogPrivacyRule("/payloads/*/entry_type", opaque),
			// Certificate bytes are the only intentionally closed binary subtrees.
			// The containing payload stays open to the exact rules below so its
			// subject and requester cannot hide behind one opaque parent.
			catalogPrivacyRule("/payloads/*/leaf_der", opaque),
			catalogPrivacyRule("/payloads/*/chain_der", opaque),
			catalogPrivacyRule("/payloads/*/leaf_sha256_fingerprint", opaque),
			catalogPrivacyRule("/payloads/*/subject", token),
			catalogPrivacyRule("/payloads/*/serial_number", opaque),
			catalogPrivacyRule("/payloads/*/requested_by", exact),
			catalogPrivacyRule("/payloads/*/idempotency_key", opaque),
			catalogPrivacyRule("/payloads/*/allow_private_endpoint", opaque),
			catalogPrivacyRule("/payloads/*/private_egress_cidrs", opaque),
			catalogPrivacyRule("/payloads/*/submission_profile", opaque),
			catalogPrivacyRule("/payloads/*/operator_correlation_ref", token),
			catalogPrivacyRule("/payloads/*/queued_at", opaque),
			catalogPrivacyRule("/payloads/*/log_public_key", opaque),
			catalogPrivacyRule("/payloads/*/certificate_sha256_fingerprint", opaque)),
		entry("discovery.found",
			catalogPrivacyRule("/kind", opaque), catalogPrivacyRule("/ref", token),
			catalogPrivacyRule("/source", opaque), catalogPrivacyRule("/provenance", token)),
		entry("discovery.network_target_blocked",
			catalogPrivacyRule("/run_id", opaque), catalogPrivacyRule("/source_id", opaque),
			catalogPrivacyRule("/target", token), catalogPrivacyRule("/reason", clear)),
		entry("discovery.ssh_target_blocked",
			catalogPrivacyRule("/run_id", opaque), catalogPrivacyRule("/source_id", opaque),
			catalogPrivacyRule("/target", token), catalogPrivacyRule("/reason", clear)),
		rejectingEntry("dynsecret.lease.revoked"),
		entry("ephemeral.issued",
			catalogPrivacyRule("/subject", token), catalogPrivacyRule("/method", opaque),
			catalogPrivacyRule("/ttl_seconds", opaque), catalogPrivacyRule("/not_after", opaque),
			catalogPrivacyRule("/recovered", opaque)),
		entry("history.tenant_data_rewrite.continuity", catalogPrivacyRule("/jws", opaque)),
		entry("issuance.host_renewal_dispatched",
			catalogPrivacyRule("/identity_id", opaque), catalogPrivacyRule("/target_id", opaque),
			catalogPrivacyRule("/target_name", token), catalogPrivacyRule("/connector", opaque),
			catalogPrivacyRule("/dns_names", opaque), catalogPrivacyRule("/ip_addresses", opaque),
			catalogPrivacyRule("/custody", opaque), catalogPrivacyRule("/detail", clear)),
		entry("issuance.profile_evaluated",
			catalogPrivacyRule("/profile", opaque), catalogPrivacyRule("/version", opaque),
			catalogPrivacyRule("/decision", opaque), catalogPrivacyRule("/reason", clear),
			catalogPrivacyRule("/protocol", opaque), catalogPrivacyRule("/identity_id", opaque)),
		entry("revocation.probe.requested",
			catalogPrivacyRule("/bucket", opaque), catalogPrivacyRule("/requested_by", exact)),
		entry("issuance.server_side_keygen",
			catalogPrivacyRule("/identity_id", opaque), catalogPrivacyRule("/name", token),
			catalogPrivacyRule("/detail", clear), catalogPrivacyRule("/successor", clear)),
		entry("cmdb.certificate_export.requested",
			catalogPrivacyRule("/id", opaque), catalogPrivacyRule("/certificate_id", opaque), catalogPrivacyRule("/fingerprint", opaque), catalogPrivacyRule("/binding_id", opaque), catalogPrivacyRule("/binding_digest", opaque), catalogPrivacyRule("/requested_by", exact)),
		entry("cmdb.certificate_export.verified",
			catalogPrivacyRule("/operation_id", opaque), catalogPrivacyRule("/binding_id", opaque), catalogPrivacyRule("/binding_digest", opaque), catalogPrivacyRule("/certificate_id", opaque), catalogPrivacyRule("/fingerprint", opaque), catalogPrivacyRule("/certificate_status", opaque), catalogPrivacyRule("/sys_id", opaque), catalogPrivacyRule("/values_digest", opaque), catalogPrivacyRule("/checked_at", opaque)),
		entry("application.ticket_requested", catalogPrivacyRule("/id", opaque), catalogPrivacyRule("/selection/application_id", opaque), catalogPrivacyRule("/selection/review_id", opaque), catalogPrivacyRule("/selection/case_id", opaque), catalogPrivacyRule("/selection/scope_digest", opaque), catalogPrivacyRule("/selection/action", opaque), catalogPrivacyRule("/binding_digest", opaque)),
		entry("application.ticket_stopped", catalogPrivacyRule("/request_id", opaque), catalogPrivacyRule("/reason", opaque)),
		entry("itsm.ticket.requested",
			catalogPrivacyRule("/id", opaque), catalogPrivacyRule("/instance_url", opaque),
			catalogPrivacyRule("/table", opaque), catalogPrivacyRule("/token_ref", opaque),
			catalogPrivacyRule("/short_description", clear), catalogPrivacyRule("/description", clear),
			catalogPrivacyRule("/category", clear), catalogPrivacyRule("/urgency", opaque),
			catalogPrivacyRule("/impact", opaque), catalogPrivacyRule("/correlation_id", opaque),
			catalogPrivacyRule("/allow_private_endpoint", opaque), catalogPrivacyRule("/private_egress_cidrs", opaque),
			catalogPrivacyRule("/requested_by", exact), catalogPrivacyRule("/certificate_id", opaque),
			catalogPrivacyRule("/incident_id", opaque)),
		entry("itsm.ticket.close_requested",
			catalogPrivacyRule("/ticket_id", opaque), catalogPrivacyRule("/instance_url", opaque),
			catalogPrivacyRule("/table", opaque), catalogPrivacyRule("/token_ref", opaque),
			catalogPrivacyRule("/correlation_id", opaque), catalogPrivacyRule("/close_notes", clear),
			catalogPrivacyRule("/allow_private_endpoint", opaque), catalogPrivacyRule("/private_egress_cidrs", opaque),
			catalogPrivacyRule("/system", opaque), catalogPrivacyRule("/transition", clear)),
		entry("lifecycle.renewal.deferred",
			catalogPrivacyRule("/reason", clear), catalogPrivacyRule("/deferred_at", opaque),
			catalogPrivacyRule("/window_open", opaque)),
		entry("mcp.tool.call",
			catalogPrivacyRule("/caller", exact), catalogPrivacyRule("/tool", opaque),
			catalogPrivacyRule("/scope", opaque), catalogPrivacyRule("/citations", opaque),
			catalogPrivacyRule("/outcome", opaque)),
		entry("mcp.tool.denied",
			catalogPrivacyRule("/caller", exact), catalogPrivacyRule("/tool", opaque),
			catalogPrivacyRule("/reason", clear)),
		entry("mcp.tool.ratelimited",
			catalogPrivacyRule("/caller", exact), catalogPrivacyRule("/tool", opaque)),
		entry("mcp.tool.rest",
			catalogPrivacyRule("/caller", exact), catalogPrivacyRule("/tool", opaque),
			catalogPrivacyRule("/method", opaque), catalogPrivacyRule("/path", token),
			catalogPrivacyRule("/status", opaque)),
		entry("mcp.tool.rest.started",
			catalogPrivacyRule("/caller", exact), catalogPrivacyRule("/tool", opaque),
			catalogPrivacyRule("/method", opaque), catalogPrivacyRule("/path", token)),
		entry("mcp.tool.rest.proposed",
			catalogPrivacyRule("/caller", exact), catalogPrivacyRule("/tool", opaque),
			catalogPrivacyRule("/approval_request_id", opaque)),
		entry("mcp.tool.proposed",
			catalogPrivacyRule("/caller", exact), catalogPrivacyRule("/tool", opaque),
			catalogPrivacyRule("/identity_id", opaque), catalogPrivacyRule("/approval_request_id", opaque)),
		entry("mcp.tool.write",
			catalogPrivacyRule("/caller", exact), catalogPrivacyRule("/tool", opaque),
			catalogPrivacyRule("/identity_id", opaque), catalogPrivacyRule("/transition", opaque),
			catalogPrivacyRule("/authority_id", opaque), catalogPrivacyRule("/serial", opaque),
			catalogPrivacyRule("/reason", clear)),
		entry("mdm.intune_scep_challenge",
			catalogPrivacyRule("/decision", opaque), catalogPrivacyRule("/reason", clear),
			catalogPrivacyRule("/transaction_id", opaque), catalogPrivacyRule("/nonce", opaque)),
		entry("mdm.intune_scep_challenge.replay_rejected",
			catalogPrivacyRule("/decision", opaque), catalogPrivacyRule("/reason", clear),
			catalogPrivacyRule("/transaction_id", opaque), catalogPrivacyRule("/nonce", opaque)),
		entry("policy.abac.decision",
			catalogPrivacyRule("/permission", opaque), catalogPrivacyRule("/action", opaque),
			catalogPrivacyRule("/actor", exact), catalogPrivacyRule("/subject", token),
			catalogPrivacyRule("/profile", opaque), catalogPrivacyRule("/issuer", opaque),
			catalogPrivacyRule("/project", opaque),
			catalogPrivacyRule("/deny", opaque), catalogPrivacyRule("/reason", clear),
			catalogPrivacyRule("/error", clear)),
		entry("policy.decision",
			catalogPrivacyRule("/action", opaque), catalogPrivacyRule("/profile", opaque),
			catalogPrivacyRule("/actor", exact), catalogPrivacyRule("/allow", opaque),
			catalogPrivacyRule("/reason", clear), catalogPrivacyRule("/error", clear), catalogPrivacyRule("/subject", token),
			catalogPrivacyRule("/request/common_name", token),
			catalogPrivacyRule("/request/dns_names/*", token),
			catalogPrivacyRule("/request/ip_addresses/*", opaque),
			catalogPrivacyRule("/request/email_addresses/*", exact),
			catalogPrivacyRule("/request/uris/*", token),
			catalogPrivacyRule("/request/lifetime_hours", opaque),
			catalogPrivacyRule("/request/key/algorithm", opaque),
			catalogPrivacyRule("/request/key/bits", opaque),
			catalogPrivacyRule("/request/issuer/source", opaque),
			catalogPrivacyRule("/request/issuer/id", opaque),
			catalogPrivacyRule("/request/issuer/name", token),
			catalogPrivacyRule("/request/owner/named", opaque),
			catalogPrivacyRule("/request/owner/id", opaque),
			catalogPrivacyRule("/request/owner/name", token),
			catalogPrivacyRule("/request/owner/kind", opaque),
			catalogPrivacyRule("/request/owner/team", token),
			catalogPrivacyRule("/request/owner/environment", opaque),
			catalogPrivacyRule("/request/owner/service", token),
			catalogPrivacyRule("/request/owner/application_id", token),
			catalogPrivacyRule("/request/owner/business_unit", token),
			catalogPrivacyRule("/request/tags/*", token),
			catalogPrivacyRule("/request/source", opaque),
			catalogPrivacyRule("/request/requester_roles/*", opaque),
			catalogPrivacyRule("/request/destination/connector", opaque),
			catalogPrivacyRule("/request/destination/target", token)),
		// Executable modules deliberately have no rewrite rule. If a module
		// contains the erased subject, erasure fails closed instead of changing
		// authorization logic or retaining an unreported subject literal.
		entry("policy.version.authored",
			catalogPrivacyRule("/id", opaque), catalogPrivacyRule("/kind", opaque),
			catalogPrivacyRule("/module_sha256", opaque), catalogPrivacyRule("/package", opaque),
			catalogPrivacyRule("/query", opaque), catalogPrivacyRule("/description", clear),
			catalogPrivacyRule("/change_ref", clear), catalogPrivacyRule("/evidence_refs/*", clear),
			catalogPrivacyRule("/author", exact)),
		entry("policy.version.activated",
			catalogPrivacyRule("/id", opaque), catalogPrivacyRule("/kind", opaque),
			catalogPrivacyRule("/reason", clear), catalogPrivacyRule("/evidence_refs/*", clear),
			catalogPrivacyRule("/activated_by", exact), catalogPrivacyRule("/previous_id", opaque),
			catalogPrivacyRule("/previous_module_sha256", opaque), catalogPrivacyRule("/previous_package", opaque),
			catalogPrivacyRule("/previous_query", opaque)),
		entry("policy.version.rolled_back",
			catalogPrivacyRule("/id", opaque), catalogPrivacyRule("/kind", opaque),
			catalogPrivacyRule("/reason", clear), catalogPrivacyRule("/evidence_refs/*", clear),
			catalogPrivacyRule("/rolled_back_by", exact), catalogPrivacyRule("/rollback_to_id", opaque),
			catalogPrivacyRule("/rollback_to_module_sha256", opaque), catalogPrivacyRule("/rollback_to_package", opaque),
			catalogPrivacyRule("/rollback_to_query", opaque)),
		entry("policy.dry_run.evaluated",
			catalogPrivacyRule("/kind", opaque), catalogPrivacyRule("/valid", opaque),
			catalogPrivacyRule("/module_sha256", opaque), catalogPrivacyRule("/allow", opaque),
			catalogPrivacyRule("/deny", opaque), catalogPrivacyRule("/reason", clear),
			catalogPrivacyRule("/error", clear), catalogPrivacyRule("/input_summary/action", opaque),
			catalogPrivacyRule("/input_summary/permission", opaque), catalogPrivacyRule("/input_summary/profile", opaque),
			catalogPrivacyRule("/input_summary/subject", token), catalogPrivacyRule("/input_summary/actor", exact),
			catalogPrivacyRule("/input_summary/tenant_id", opaque), catalogPrivacyRule("/idempotency_key", opaque)),
		entry("privacy.subject.exported",
			catalogPrivacyRule("/caller", exact), catalogPrivacyRule("/subject_ref", opaque),
			catalogPrivacyRule("/records", opaque), catalogPrivacyRule("/truncated/*", opaque)),
		entry("pkisecret.issued",
			catalogPrivacyRule("/name", token), catalogPrivacyRule("/version", opaque)),
		entry("profile.edit_approval.approved",
			catalogPrivacyRule("/id", opaque), catalogPrivacyRule("/approver", exact),
			catalogPrivacyRule("/requester", exact), catalogPrivacyRule("/resource", token),
			catalogPrivacyRule("/sole_operator", opaque)),
		entry("profile.edit_approval.refused",
			catalogPrivacyRule("/id", opaque), catalogPrivacyRule("/approver", exact),
			catalogPrivacyRule("/reason", clear)),
		entry("profile.edit_approval.denied",
			catalogPrivacyRule("/id", opaque), catalogPrivacyRule("/approver", exact),
			catalogPrivacyRule("/requester", exact), catalogPrivacyRule("/resource", token),
			catalogPrivacyRule("/reason", clear), catalogPrivacyRule("/withdrawn", opaque)),
		entry("profile.edit_approval.requested",
			catalogPrivacyRule("/request/id", opaque), catalogPrivacyRule("/request/tenant_id", opaque),
			catalogPrivacyRule("/request/kind", opaque), catalogPrivacyRule("/request/resource", token),
			catalogPrivacyRule("/request/requester", exact), catalogPrivacyRule("/request/required_approvals", opaque),
			catalogPrivacyRule("/request/approvals", opaque), catalogPrivacyRule("/request/state", opaque),
			catalogPrivacyRule("/request/credential_id", opaque), catalogPrivacyRule("/request/payload", opaque),
			catalogPrivacyRule("/request/created_at", opaque), catalogPrivacyRule("/request/expires_at", opaque),
			catalogPrivacyRule("/name", token), catalogPrivacyRule("/spec", opaque),
			catalogPrivacyRule("/restored_from_version", opaque), catalogPrivacyRule("/restore_reason", clear),
			catalogPrivacyRule("/expected_active_version", opaque)),
		entry("protocol.cmp.enroll",
			catalogPrivacyRule("/op", opaque), catalogPrivacyRule("/decision", opaque),
			catalogPrivacyRule("/reason", clear), catalogPrivacyRule("/transaction_id", opaque),
			catalogPrivacyRule("/profile", opaque)),
		estDecision("protocol.est.cacerts"),
		estDecision("protocol.est.serverkeygen"),
		estDecision("protocol.est.simpleenroll"),
		estDecision("protocol.est.simplereenroll"),
		estDecision("protocol.est.est-enroll"),
		estDecision("protocol.est.est-reenroll"),
		estDecision("protocol.est.est-serverkeygen"),
		entry("protocol.eval_profile.activated",
			catalogPrivacyRule("/profile", opaque), catalogPrivacyRule("/protocols/*", opaque)),
		entry("protocol.issued",
			catalogPrivacyRule("/protocol", opaque), catalogPrivacyRule("/serial", opaque),
			catalogPrivacyRule("/decision", opaque)),
		entry("protocol.revoked",
			catalogPrivacyRule("/protocol", opaque), catalogPrivacyRule("/serial", opaque),
			catalogPrivacyRule("/reason_code", opaque), catalogPrivacyRule("/decision", opaque)),
		entry("protocol.scep.enroll",
			catalogPrivacyRule("/op", opaque), catalogPrivacyRule("/decision", opaque),
			catalogPrivacyRule("/reason", clear), catalogPrivacyRule("/transaction_id", opaque),
			catalogPrivacyRule("/profile", opaque)),
		entry("protocol.scep.issuance.observed",
			catalogPrivacyRule("/transaction_id", opaque), catalogPrivacyRule("/device_serial", token),
			catalogPrivacyRule("/profile", opaque), catalogPrivacyRule("/enrollment_authorized", opaque), catalogPrivacyRule("/outcome", opaque),
			catalogPrivacyRule("/detail", clear), catalogPrivacyRule("/certificate_serial", opaque),
			catalogPrivacyRule("/certificate_fingerprint", opaque), catalogPrivacyRule("/certificate_not_after", opaque)),
		entry("protocol.scep.request.observed",
			catalogPrivacyRule("/transaction_id", opaque), catalogPrivacyRule("/device_serial", token),
			catalogPrivacyRule("/profile", opaque), catalogPrivacyRule("/enrollment_authorized", opaque), catalogPrivacyRule("/outcome", opaque),
			catalogPrivacyRule("/detail", clear), catalogPrivacyRule("/certificate_serial", opaque),
			catalogPrivacyRule("/certificate_fingerprint", opaque), catalogPrivacyRule("/certificate_not_after", opaque)),
		entry("rca.evidence.gathered",
			catalogPrivacyRule("/subject", token), catalogPrivacyRule("/items", opaque)),
		entry("rotation.completed", catalogPrivacyRule("/key", token), catalogPrivacyRule("/phase", opaque)),
		entry("rotation.failed", catalogPrivacyRule("/key", token), catalogPrivacyRule("/phase", opaque)),
		entry("rotation.queued", catalogPrivacyRule("/key", token), catalogPrivacyRule("/phase", opaque)),
		entry("rotation.retire_pending", catalogPrivacyRule("/key", token), catalogPrivacyRule("/phase", opaque)),
		entry("rotation.rollback_failed", catalogPrivacyRule("/key", token), catalogPrivacyRule("/phase", opaque)),
		entry("rotation.rolled_back", catalogPrivacyRule("/key", token), catalogPrivacyRule("/phase", opaque)),
		entry("rotation.staged", catalogPrivacyRule("/key", token), catalogPrivacyRule("/phase", opaque)),
		entry("secret.access",
			catalogPrivacyRule("/principal", exact), catalogPrivacyRule("/path", token),
			catalogPrivacyRule("/action", opaque), catalogPrivacyRule("/decision", opaque)),
		entry("secret.access.denied",
			catalogPrivacyRule("/principal", exact), catalogPrivacyRule("/path", token),
			catalogPrivacyRule("/reason", clear)),
		// A236-L4: a deleted secret purged by an operator or the retention sweep.
		entry("secret.deleted_purged",
			catalogPrivacyRule("/name", token), catalogPrivacyRule("/reason", opaque)),
		entry("secret.imported",
			catalogPrivacyRule("/name", token), catalogPrivacyRule("/version", opaque)),
		entry("secret.purged", catalogPrivacyRule("/path", token)),
		entry("secret.rotation.completed",
			catalogPrivacyRule("/name", token), catalogPrivacyRule("/version", opaque)),
		entry("secret.rotation.queued",
			catalogPrivacyRule("/name", token), catalogPrivacyRule("/version", opaque)),
		entry("secret.rotation_schedule.completed",
			catalogPrivacyRule("/name", token), catalogPrivacyRule("/version", opaque)),
		entry("secret.rotation_schedule.queued",
			catalogPrivacyRule("/name", token), catalogPrivacyRule("/version", opaque)),
		entry("secret.scan_hook.refused",
			catalogPrivacyRule("/hook_id", opaque), catalogPrivacyRule("/delivery", opaque),
			catalogPrivacyRule("/reason", clear), catalogPrivacyRule("/coalesced", clear)),
		entry("secret.share.viewed",
			catalogPrivacyRule("/share_id", opaque), catalogPrivacyRule("/token_sha256", opaque)),
		entry("secret.shared",
			catalogPrivacyRule("/share_id", opaque), catalogPrivacyRule("/token_sha256", opaque)),
		entry("secret.sync.delivered",
			catalogPrivacyRule("/key", token), catalogPrivacyRule("/target", token),
			catalogPrivacyRule("/id", opaque), catalogPrivacyRule("/attempts", opaque),
			catalogPrivacyRule("/remote_version", opaque)),
		entry("secret.sync.enqueued", catalogPrivacyRule("/key", token), catalogPrivacyRule("/target", token)),
		entry("secret.sync.receiver_settled",
			catalogPrivacyRule("/id", opaque), catalogPrivacyRule("/tenant_epoch", opaque),
			catalogPrivacyRule("/outbox_id", opaque), catalogPrivacyRule("/receiver_io_starts", opaque),
			catalogPrivacyRule("/method", opaque), catalogPrivacyRule("/actor", exact),
			catalogPrivacyRule("/detail", clear)),
		entry("secret.sync.requested",
			catalogPrivacyRule("/name", token), catalogPrivacyRule("/version", opaque)),
		entry("secret.version.written",
			catalogPrivacyRule("/path", token), catalogPrivacyRule("/version", opaque),
			catalogPrivacyRule("/sealed", opaque),
			catalogPrivacyRule("/envelope/format", opaque),
			catalogPrivacyRule("/envelope/version", opaque),
			catalogPrivacyRule("/envelope/wrapped_dek", opaque),
			catalogPrivacyRule("/envelope/dek_nonce", opaque),
			catalogPrivacyRule("/envelope/nonce", opaque),
			catalogPrivacyRule("/envelope/ciphertext", opaque),
			catalogPrivacyRule("/name", token), catalogPrivacyRule("/written_at", opaque),
			catalogPrivacyRule("/recovered_from_version", opaque)),
		entry("secretscan.finding",
			catalogPrivacyRule("/scanner", opaque), catalogPrivacyRule("/rule", opaque),
			catalogPrivacyRule("/file", token), catalogPrivacyRule("/ref", token)),
		entry("secretscli.fetch", catalogPrivacyRule("/path", token)),
		entry("secretscli.inject", catalogPrivacyRule("/vars/*", token)),
		entry("secretscli.set", catalogPrivacyRule("/path", token)),
		entry("spiffe.svid.issued",
			catalogPrivacyRule("/type", opaque), catalogPrivacyRule("/spiffe_id", token),
			catalogPrivacyRule("/ca_id", opaque), catalogPrivacyRule("/host", opaque),
			catalogPrivacyRule("/entry_digest", opaque), catalogPrivacyRule("/serial", opaque),
			catalogPrivacyRule("/not_after", opaque)),
		entry("spiffe.workload_api.local_socket_used",
			catalogPrivacyRule("/type", opaque), catalogPrivacyRule("/detail", clear)),
		entry("ssh.attested_cert.issued",
			catalogPrivacyRule("/key_id", token), catalogPrivacyRule("/serial", opaque),
			catalogPrivacyRule("/method", opaque), catalogPrivacyRule("/subject", token),
			catalogPrivacyRule("/approver", exact), catalogPrivacyRule("/principals/*", token),
			catalogPrivacyRule("/critical_options", opaque)),
		entry("ssh.cert.issued",
			catalogPrivacyRule("/type", opaque), catalogPrivacyRule("/key_id", token),
			catalogPrivacyRule("/serial", opaque), catalogPrivacyRule("/principals", opaque),
			catalogPrivacyRule("/principal_names/*", token), catalogPrivacyRule("/valid_after", opaque),
			catalogPrivacyRule("/valid_before", opaque), catalogPrivacyRule("/profile", opaque)),
		entry("ssh.cert.revoked",
			catalogPrivacyRule("/serial", opaque), catalogPrivacyRule("/key_id", opaque),
			catalogPrivacyRule("/reason", clear)),
		entry("ssh.host.retired",
			catalogPrivacyRule("/id", opaque), catalogPrivacyRule("/tenant_id", opaque),
			catalogPrivacyRule("/host", token), catalogPrivacyRule("/source_id", opaque),
			catalogPrivacyRule("/run_id", opaque), catalogPrivacyRule("/identity_id", opaque),
			catalogPrivacyRule("/reason", clear), catalogPrivacyRule("/status", opaque),
			catalogPrivacyRule("/recorded_at", opaque)),
		entry("ssh.krl.timestamps.enabled", catalogPrivacyRule("/format", opaque)),
		entry("ssh.krl.adopted",
			catalogPrivacyRule("/adoption_id", opaque), catalogPrivacyRule("/predecessor_version", opaque),
			catalogPrivacyRule("/part", opaque), catalogPrivacyRule("/parts", opaque),
			catalogPrivacyRule("/serial_ranges/*/lo", opaque), catalogPrivacyRule("/serial_ranges/*/hi", opaque),
			catalogPrivacyRule("/key_ids/*", opaque), catalogPrivacyRule("/keys/*", opaque),
			catalogPrivacyRule("/key_sha1/*", opaque), catalogPrivacyRule("/key_sha256/*", opaque),
			catalogPrivacyRule("/scopes/*/ca_key", opaque),
			catalogPrivacyRule("/scopes/*/serial_ranges/*/lo", opaque), catalogPrivacyRule("/scopes/*/serial_ranges/*/hi", opaque),
			catalogPrivacyRule("/scopes/*/key_ids/*", opaque)),
		entry("ssh.krl.adoption.reset",
			catalogPrivacyRule("/adoption_id", opaque), catalogPrivacyRule("/release_sha256", opaque),
			catalogPrivacyRule("/reset", opaque), catalogPrivacyRule("/not_after", opaque),
			catalogPrivacyRule("/reset_by", exact)),
		entry("ssh.trust_rollout.recorded",
			catalogPrivacyRule("/id", opaque), catalogPrivacyRule("/tenant_id", opaque),
			catalogPrivacyRule("/source_id", opaque), catalogPrivacyRule("/target_hosts/*", token),
			catalogPrivacyRule("/candidate_ca_fingerprint", opaque),
			catalogPrivacyRule("/reload_command", clear), catalogPrivacyRule("/health_command", clear),
			catalogPrivacyRule("/rollback_plan", clear), catalogPrivacyRule("/status", opaque),
			catalogPrivacyRule("/confirmed", opaque), catalogPrivacyRule("/recorded_at", opaque)),
		entry("ssh.trust.added", catalogPrivacyRule("/detail", clear)),
		entry("ssh.trust.removed", catalogPrivacyRule("/detail", clear)),
		entry("ssh.trust.rollback_failed", catalogPrivacyRule("/detail", clear)),
		entry("ssh.trust.rolled_back", catalogPrivacyRule("/detail", clear)),
		entry("transit.decrypt", catalogPrivacyRule("/key", token)),
		entry("transit.encrypt", catalogPrivacyRule("/key", token)),
		entry("transit.hmac", catalogPrivacyRule("/key", token)),
		entry("transit.key.created", catalogPrivacyRule("/key", token)),
		entry("transit.key.deleted", catalogPrivacyRule("/key", token)),
		entry("transit.key.rotated", catalogPrivacyRule("/key", token)),
		entry("transit.key.trimmed", catalogPrivacyRule("/key", token)),
		entry("transit.rewrap", catalogPrivacyRule("/key", token)),
		entry("transit.sign", catalogPrivacyRule("/key", token)),
		entry("transit.verify", catalogPrivacyRule("/key", token)),
		entry("tsa.timestamp.issued",
			catalogPrivacyRule("/serial", opaque), catalogPrivacyRule("/gen_time", opaque)),
		entry("vault.compat.mount.disabled",
			catalogPrivacyRule("/path", token), catalogPrivacyRule("/type", opaque),
			catalogPrivacyRule("/description", clear), catalogPrivacyRule("/options", jsonID)),
		entry("vault.compat.mount.enabled",
			catalogPrivacyRule("/path", token), catalogPrivacyRule("/type", opaque),
			catalogPrivacyRule("/description", clear), catalogPrivacyRule("/options", jsonID)),
		entry("vault.compat.policy.deleted", catalogPrivacyRule("/name", token), catalogPrivacyRule("/policy", opaque)),
		entry("vault.compat.policy.put", catalogPrivacyRule("/name", token), catalogPrivacyRule("/policy", clear)),
	}
	catalog = append(catalog, productionPrivacyEventPolicy{
		ProductionPrivacyEventSchema: ProductionPrivacyEventSchema{EventType: "dependency.released", SchemaVersion: 2},
		Policy: catalogPrivacyPolicy(catalogPrivacyPayloadShape(
			`{"tenant_id":"","key_id":"","dependent":{"class":"credential","id":""},"source_event_id":"","source_sequence":1,"serial":"","certificate_sha256":"","ceremony_id":"","actor":"","approval_event_ids":[""],"reason":"expired-requester-custody-external-use-risk-accepted","risk_accepted":true}`,
			catalogPrivacyShapeOptions{}),
			catalogPrivacyRule("/tenant_id", opaque), catalogPrivacyRule("/key_id", opaque),
			catalogPrivacyRule("/dependent/class", opaque), catalogPrivacyRule("/dependent/id", opaque),
			catalogPrivacyRule("/source_event_id", opaque), catalogPrivacyRule("/source_sequence", opaque),
			catalogPrivacyRule("/serial", opaque), catalogPrivacyRule("/certificate_sha256", opaque),
			catalogPrivacyRule("/ceremony_id", opaque), catalogPrivacyRule("/actor", exact),
			catalogPrivacyRule("/approval_event_ids/*", opaque), catalogPrivacyRule("/reason", opaque),
			catalogPrivacyRule("/risk_accepted", opaque)),
	})
	catalog = append(catalog, productionPrivacyEventPolicy{
		ProductionPrivacyEventSchema: ProductionPrivacyEventSchema{EventType: "dependency.released", SchemaVersion: 3},
		Policy: catalogPrivacyPolicy(catalogPrivacyPayloadShape(
			`{"tenant_id":"","key_id":"","dependent":{"class":"credential","id":""},"source_event_id":"","source_sequence":1,"serial":"","certificate_sha256":"","ceremony_id":"","actor":"","approval_event_ids":[""],"reason":"revoked-unserved-host-custody-external-use-risk-accepted","risk_accepted":true,"revocation_event_id":"","revocation_sequence":1}`,
			catalogPrivacyShapeOptions{}),
			catalogPrivacyRule("/tenant_id", opaque), catalogPrivacyRule("/key_id", opaque),
			catalogPrivacyRule("/dependent/class", opaque), catalogPrivacyRule("/dependent/id", opaque),
			catalogPrivacyRule("/source_event_id", opaque), catalogPrivacyRule("/source_sequence", opaque),
			catalogPrivacyRule("/serial", opaque), catalogPrivacyRule("/certificate_sha256", opaque),
			catalogPrivacyRule("/ceremony_id", opaque), catalogPrivacyRule("/actor", exact),
			catalogPrivacyRule("/approval_event_ids/*", opaque), catalogPrivacyRule("/reason", opaque),
			catalogPrivacyRule("/risk_accepted", opaque), catalogPrivacyRule("/revocation_event_id", opaque),
			catalogPrivacyRule("/revocation_sequence", opaque)),
	})
	// C0543: version 4 names the mint and revocation by event ID only. It
	// carries no source_sequence or revocation_sequence; the revocation ID is
	// present exactly for a revoked host-custody release.
	catalog = append(catalog, productionPrivacyEventPolicy{
		ProductionPrivacyEventSchema: ProductionPrivacyEventSchema{EventType: "dependency.released", SchemaVersion: 4},
		Policy: catalogPrivacyPolicy(catalogPrivacyPayloadShape(
			`{"tenant_id":"","key_id":"","dependent":{"class":"credential","id":""},"source_event_id":"","serial":"","certificate_sha256":"","revocation_event_id":"","ceremony_id":"","actor":"","approval_event_ids":[""],"reason":"expired-requester-custody-external-use-risk-accepted","risk_accepted":true}`,
			catalogPrivacyShapeOptions{Optional: []string{"/revocation_event_id"}}),
			catalogPrivacyRule("/tenant_id", opaque), catalogPrivacyRule("/key_id", opaque),
			catalogPrivacyRule("/dependent/class", opaque), catalogPrivacyRule("/dependent/id", opaque),
			catalogPrivacyRule("/source_event_id", opaque), catalogPrivacyRule("/serial", opaque),
			catalogPrivacyRule("/certificate_sha256", opaque), catalogPrivacyRule("/revocation_event_id", opaque),
			catalogPrivacyRule("/ceremony_id", opaque), catalogPrivacyRule("/actor", exact),
			catalogPrivacyRule("/approval_event_ids/*", opaque), catalogPrivacyRule("/reason", opaque),
			catalogPrivacyRule("/risk_accepted", opaque)),
	})
	// C0543: the KEM re-wrap request names its inventory snapshot by the
	// tenant's keyed stream reference from version 2 on. The field set is
	// version 1's; only the meaning of inventory_sequence changed.
	if shape, ok := coreProductionPrivacyPayloadShape("nhi.kem.rewrap.requested"); ok {
		catalog = append(catalog, productionPrivacyEventPolicy{
			ProductionPrivacyEventSchema: ProductionPrivacyEventSchema{EventType: "nhi.kem.rewrap.requested", SchemaVersion: 2},
			Policy:                       PrivacyEventPolicy{PayloadShape: shape, RejectSubjectData: true},
		})
	} else {
		panic("events: core privacy catalog has no payload shape for nhi.kem.rewrap.requested")
	}
	// A126: transit lifecycle facts. The key name may carry a subject, as in
	// schema 1; the kind and version are opaque metadata.
	for _, eventType := range []string{"transit.key.created", "transit.key.rotated", "transit.key.trimmed", "transit.key.deleted"} {
		catalog = append(catalog, productionPrivacyEventPolicy{
			ProductionPrivacyEventSchema: ProductionPrivacyEventSchema{EventType: eventType, SchemaVersion: 2},
			Policy: catalogPrivacyPolicy(catalogPrivacyPayloadShape(`{"key":"","kind":"aead","version":1}`, catalogPrivacyShapeOptions{}),
				catalogPrivacyRule("/key", token), catalogPrivacyRule("/kind", opaque), catalogPrivacyRule("/version", opaque)),
		})
	}
	catalog = append(catalog, productionPrivacyEventPolicy{
		ProductionPrivacyEventSchema: ProductionPrivacyEventSchema{EventType: "vault.compat.mount.enabled", SchemaVersion: 2},
		Policy: catalogPrivacyPolicy(catalogPrivacyPayloadShape(
			`{"path":"","type":"","description":"","options":{"key":""},"namespace_version":1}`,
			catalogPrivacyShapeOptions{
				Optional: []string{"/description", "/options"}, DynamicObject: []string{"/options"},
				Nullable: []string{"/options"},
			}),
			catalogPrivacyRule("/path", token), catalogPrivacyRule("/type", opaque),
			catalogPrivacyRule("/description", clear), catalogPrivacyRule("/options", jsonID),
			catalogPrivacyRule("/namespace_version", opaque)),
	})
	catalog = append(catalog, productionPrivacyEventPolicy{
		ProductionPrivacyEventSchema: ProductionPrivacyEventSchema{EventType: "endpoint.containment.requested", SchemaVersion: 2},
		Policy: catalogPrivacyPolicy(endpointContainmentRequestedV2PrivacyPayloadShape(),
			catalogPrivacyRule("/target_id", opaque), catalogPrivacyRule("/target_revision", opaque),
			catalogPrivacyRule("/identity_id", opaque), catalogPrivacyRule("/expected_fingerprint", opaque),
			catalogPrivacyRule("/required_agent_id", opaque), catalogPrivacyRule("/connector", opaque),
			catalogPrivacyRule("/target", token), catalogPrivacyRule("/reason", clear),
			catalogPrivacyRule("/requested_by", exact), catalogPrivacyRule("/idempotency_key", opaque),
			catalogPrivacyRule("/outbox_id", opaque), catalogPrivacyRule("/receipt_id", opaque)),
	})
	catalog = append(catalog, productionPrivacyEventPolicy{
		ProductionPrivacyEventSchema: ProductionPrivacyEventSchema{EventType: "ai.query.answered", SchemaVersion: 2},
		Policy: catalogPrivacyPolicy(aiQueryAnsweredV2PrivacyPayloadShape(),
			catalogPrivacyRule("/subject", token), catalogPrivacyRule("/rows", opaque),
			catalogPrivacyRule("/citations", opaque), catalogPrivacyRule("/grounded", opaque),
			catalogPrivacyRule("/sufficient", opaque), catalogPrivacyRule("/expiry_days", opaque),
			catalogPrivacyRule("/window_after", opaque), catalogPrivacyRule("/window_before", opaque),
			catalogPrivacyRule("/truncated", opaque)),
	})
	// v3 records how a question was planned: the plan kind and its clause kinds,
	// never the values taken from the question, and an exact count when asked.
	catalog = append(catalog, productionPrivacyEventPolicy{
		ProductionPrivacyEventSchema: ProductionPrivacyEventSchema{EventType: "ai.query.answered", SchemaVersion: 3},
		Policy: catalogPrivacyPolicy(aiQueryAnsweredV3PrivacyPayloadShape(),
			catalogPrivacyRule("/subject", token), catalogPrivacyRule("/rows", opaque),
			catalogPrivacyRule("/citations", opaque), catalogPrivacyRule("/grounded", opaque),
			catalogPrivacyRule("/sufficient", opaque), catalogPrivacyRule("/expiry_days", opaque),
			catalogPrivacyRule("/window_after", opaque), catalogPrivacyRule("/window_before", opaque),
			catalogPrivacyRule("/truncated", opaque), catalogPrivacyRule("/plan", opaque),
			catalogPrivacyRule("/clauses/*", opaque), catalogPrivacyRule("/count", opaque),
			catalogPrivacyRule("/counted", opaque)),
	})
	catalog = append(catalog, productionPrivacyEventPolicy{
		ProductionPrivacyEventSchema: ProductionPrivacyEventSchema{EventType: "ca.authority.horizon_alerted", SchemaVersion: 2},
		Policy: catalogPrivacyPolicy(caHorizonAlertedV2PrivacyPayloadShape(),
			catalogPrivacyRule("/ca_authority_id", opaque), catalogPrivacyRule("/common_name", token),
			catalogPrivacyRule("/kind", opaque), catalogPrivacyRule("/not_after", opaque),
			catalogPrivacyRule("/horizon_months", opaque), catalogPrivacyRule("/months_remaining", opaque),
			catalogPrivacyRule("/renew_by", opaque), catalogPrivacyRule("/validity_compressed", opaque),
			catalogPrivacyRule("/dependent_certificates", opaque),
			catalogPrivacyRule("/alert_kind", opaque), catalogPrivacyRule("/alert_detail", token),
			catalogPrivacyRule("/severity", opaque), catalogPrivacyRule("/expiry_unknown", opaque),
			catalogPrivacyRule("/truncated_leaves", opaque)),
	})
	// C0543: these types name their outbox row by reference from the version
	// below; the field set, and so the policy and shape, repeat the base version.
	for _, derived := range []struct {
		eventType     string
		version, base int
	}{
		{"endpoint.containment.requested", 3, 2},
		{"endpoint.purge.requested", 2, DefaultSchemaVersion},
		{"connector.takedown.requested", 2, DefaultSchemaVersion},
		{"secret.sync.receiver_settled", 2, DefaultSchemaVersion},
	} {
		found := false
		for _, base := range catalog {
			if base.EventType == derived.eventType && base.SchemaVersion == derived.base {
				catalog = append(catalog, productionPrivacyEventPolicy{
					ProductionPrivacyEventSchema: ProductionPrivacyEventSchema{EventType: derived.eventType, SchemaVersion: derived.version},
					Policy:                       base.Policy,
				})
				found = true
				break
			}
		}
		if !found {
			panic(fmt.Sprintf("events: no base policy for %s v%d", derived.eventType, derived.base))
		}
	}
	sort.Slice(catalog, func(i, j int) bool {
		if catalog[i].EventType == catalog[j].EventType {
			return catalog[i].SchemaVersion < catalog[j].SchemaVersion
		}
		return catalog[i].EventType < catalog[j].EventType
	})
	return catalog
}()

// CoreProductionPrivacyEventSchemas returns a defensive copy of the exact core
// non-projector vocabulary. It is used by assembly tests and by static census
// guards; callers cannot mutate the registered catalog.
func CoreProductionPrivacyEventSchemas() []ProductionPrivacyEventSchema {
	out := make([]ProductionPrivacyEventSchema, len(coreProductionPrivacyEventCatalog))
	for i, entry := range coreProductionPrivacyEventCatalog {
		out[i] = entry.ProductionPrivacyEventSchema
	}
	return out
}

func init() {
	seen := make(map[ProductionPrivacyEventSchema]struct{}, len(coreProductionPrivacyEventCatalog))
	for _, entry := range coreProductionPrivacyEventCatalog {
		if _, duplicate := seen[entry.ProductionPrivacyEventSchema]; duplicate {
			panic(fmt.Sprintf("events: duplicate core privacy catalog entry for %s v%d", entry.EventType, entry.SchemaVersion))
		}
		seen[entry.ProductionPrivacyEventSchema] = struct{}{}
		if err := RegisterPrivacyEventPolicy(entry.EventType, entry.SchemaVersion, entry.Policy); err != nil {
			panic(fmt.Sprintf("events: register core privacy catalog entry %s v%d: %v", entry.EventType, entry.SchemaVersion, err))
		}
	}
}
