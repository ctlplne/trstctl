// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// catalogPrivacyShapeOptions makes the non-projector catalog state its JSON
// contract independently of its privacy modes. Example contains every known
// field with one representative array element. Optional removes the named
// field from its parent's required set; Nullable preserves a concrete kind but
// also permits JSON null; DynamicObject declares a string-keyed map; Open
// declares an intentionally schemaless json.RawMessage/interface subtree.
type catalogPrivacyShapeOptions struct {
	Optional      []string
	Nullable      []string
	DynamicObject []string
	Open          []string
}

func catalogPrivacyPayloadShape(example string, options catalogPrivacyShapeOptions) PrivacyPayloadShape {
	data := []byte(example)
	if !json.Valid(data) {
		panic(fmt.Sprintf("events: invalid privacy catalog shape example %q", example))
	}
	if err := validatePrivacyJSONUniqueKeys(data); err != nil {
		panic(fmt.Sprintf("events: invalid privacy catalog shape example: %v", err))
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		panic(fmt.Sprintf("events: decode privacy catalog shape example: %v", err))
	}
	root := catalogPrivacyShapeNode(value)
	if root.kind != privacyPayloadShapeObject {
		panic("events: privacy catalog payload shape root must be an object")
	}
	for _, path := range options.Optional {
		parent, field := catalogPrivacyShapeParent(root, path)
		if parent.kind != privacyPayloadShapeObject {
			panic(fmt.Sprintf("events: optional privacy catalog path %q has a non-object parent", path))
		}
		if _, exists := parent.fields[field]; !exists {
			panic(fmt.Sprintf("events: optional privacy catalog path %q is absent", path))
		}
		delete(parent.requiredFields, field)
	}
	for _, path := range options.Nullable {
		catalogPrivacyShapeAt(root, path).nullable = true
	}
	for _, path := range options.DynamicObject {
		node := catalogPrivacyShapeAt(root, path)
		if node.kind != privacyPayloadShapeObject {
			panic(fmt.Sprintf("events: dynamic privacy catalog path %q is not represented as an object", path))
		}
		node.kind = privacyPayloadShapeMap
		node.fields = nil
		node.requiredFields = nil
		node.element = &privacyPayloadShapeNode{kind: privacyPayloadShapeOpen, nullable: true}
	}
	for _, path := range options.Open {
		node := catalogPrivacyShapeAt(root, path)
		node.kind = privacyPayloadShapeOpen
		node.fields = nil
		node.requiredFields = nil
		node.element = nil
	}
	return PrivacyPayloadShape{root: root}
}

func catalogPrivacyShapeNode(value any) *privacyPayloadShapeNode {
	switch typed := value.(type) {
	case string:
		return &privacyPayloadShapeNode{kind: privacyPayloadShapeScalar, scalar: privacyPayloadScalarString}
	case json.Number:
		return &privacyPayloadShapeNode{kind: privacyPayloadShapeScalar, scalar: privacyPayloadScalarNumber}
	case bool:
		return &privacyPayloadShapeNode{kind: privacyPayloadShapeScalar, scalar: privacyPayloadScalarBoolean}
	case map[string]any:
		node := &privacyPayloadShapeNode{
			kind: privacyPayloadShapeObject, fields: make(map[string]*privacyPayloadShapeNode, len(typed)),
			requiredFields: make(map[string]struct{}, len(typed)),
		}
		for field, child := range typed {
			node.fields[field] = catalogPrivacyShapeNode(child)
			node.requiredFields[field] = struct{}{}
		}
		return node
	case []any:
		if len(typed) != 1 {
			panic("events: privacy catalog array example must contain exactly one element")
		}
		return &privacyPayloadShapeNode{
			kind: privacyPayloadShapeArray, nullable: true,
			element: catalogPrivacyShapeNode(typed[0]),
		}
	case nil:
		panic("events: privacy catalog examples use Nullable with a concrete non-null value")
	default:
		panic(fmt.Sprintf("events: unsupported privacy catalog shape example value %T", value))
	}
}

func catalogPrivacyShapeAt(root *privacyPayloadShapeNode, path string) *privacyPayloadShapeNode {
	segments := parsePrivacyPath(path)
	node := root
	for _, segment := range segments {
		switch {
		case segment == "*" && node.kind == privacyPayloadShapeArray:
			node = node.element
		case node.kind == privacyPayloadShapeObject:
			node = node.fields[segment]
		default:
			node = nil
		}
		if node == nil {
			panic(fmt.Sprintf("events: privacy catalog shape path %q is absent", path))
		}
	}
	return node
}

func catalogPrivacyShapeParent(root *privacyPayloadShapeNode, path string) (*privacyPayloadShapeNode, string) {
	segments := parsePrivacyPath(path)
	if len(segments) == 0 {
		panic("events: privacy catalog field path is empty")
	}
	if len(segments) == 1 {
		return root, segments[0]
	}
	parentPath := "/"
	for i, segment := range segments[:len(segments)-1] {
		if i > 0 {
			parentPath += "/"
		}
		parentPath += segment
	}
	return catalogPrivacyShapeAt(root, parentPath), segments[len(segments)-1]
}

// coreProductionPrivacyPayloadShape is deliberately a separate switch from the
// privacy-rule catalog. A mode such as opaque_exact says what erasure may do; it
// does not say whether the producer encoded a string, number, array, or object.
// Keeping the shape here prevents a mode edit from silently widening JSON.
func coreProductionPrivacyPayloadShape(eventType string) (PrivacyPayloadShape, bool) {
	shape := func(example string, options ...catalogPrivacyShapeOptions) PrivacyPayloadShape {
		if len(options) == 0 {
			return catalogPrivacyPayloadShape(example, catalogPrivacyShapeOptions{})
		}
		if len(options) != 1 {
			panic("events: core privacy shape accepts at most one option set")
		}
		return catalogPrivacyPayloadShape(example, options[0])
	}
	switch eventType {
	case "nhi.algorithm.genesis":
		// A17: predecessor_custody names who holds the genesis key ("signer" or
		// "workload"); it is omitted for the signer-held default.
		return shape(`{"request_id":"","identity_id":"","tenant_id":"","deployment_scope":"","algorithm":"","public_key_der":"","epoch":0,"trust_root_att":"","trust_root_public_der":"","predecessor_custody":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/predecessor_custody"}}), true
	case "nhi.delegation.applied":
		return shape(`{"tenant_id":"","receipt_json":""}`), true
	case "nhi.recovery.policy.configured":
		return shape(`{"tenant_id":"","identity_id":"","threshold":1,"roster":[{"ID":"","PubDER":""}],"trust_root_der":""}`), true
	case "nhi.recovery.successor.prepared":
		return shape(`{"tenant_id":"","identity_id":"","epoch":1,"algorithm":"","handle":"","public_key_der":"","deployment_scope":"","request_id":"","signer_signature":"","attestation_algorithm":"","attestation_public_key_der":"","attestation_signature":""}`), true
	case "nhi.recovery.recorded":
		return shape(`{"tenant_id":"","identity_id":"","epoch":1,"request_id":"","request_digest":"","trust_root_der":"","record_json":""}`), true
	case "nhi.recovery.proof.issued":
		return shape(`{"tenant_id":"","identity_id":"","epoch":1,"request_id":"","record_event_id":"","log_public_key_der":"","proof_bytes":""}`), true
	case "nhi.kem.rewrap.recorded":
		return shape(`{"tenant_id":"","identity_id":"","epoch":1,"request_id":"","request_digest":"","record_json":"","stages":[""]}`), true
	case "nhi.kem.rewrap.requested":
		// A16: the request snapshots the predecessor epoch's data-key inventory and
		// may attest that an empty stage is intentionally empty; both are omitted
		// when zero/false.
		return shape(`{"tenant_id":"","identity_id":"","predecessor_epoch":0,"request_id":"","request_digest":"","stages":[""],"inventory_sequence":0,"empty_inventory_attested":false}`,
			catalogPrivacyShapeOptions{Optional: []string{"/inventory_sequence", "/empty_inventory_attested"}}), true
	case "nhi.kem.data_key.registered":
		// A16: an operator-registered KEM-wrapped data-key envelope (ciphertext
		// and digests only; the data key itself never reaches the control plane).
		return shape(`{"tenant_id":"","identity_id":"","epoch":0,"target_ref":"","stage":"","kem_ciphertext":"","wrapped_dek":"","dek_sha256":""}`), true
	case "nhi.kem.data_key.rewrapped":
		return shape(`{"tenant_id":"","identity_id":"","predecessor_epoch":0,"epoch":0,"target_ref":"","stage":"","request_id":"","request_digest":"","predecessor_ciphertext_sha256":"","kem_ciphertext":"","wrapped_dek":"","dek_sha256":"","readback_dek_sha256":""}`), true
	case "nhi.kem.rewrap.stage_completed":
		return shape(`{"tenant_id":"","identity_id":"","predecessor_epoch":0,"epoch":0,"request_id":"","request_digest":"","stage":"","target_count":0,"receipts_sha256":""}`), true
	case "nhi.issuer.authority.registered":
		return shape(`{"tenant_id":"","issuer_id":"","identity_id":"","current_epoch":0,"ca_key_handle":"","ca_cert_der":""}`), true
	case "nhi.federation.bridge.imported":
		return shape(`{"tenant_id":"","request_id":"","request_digest":"","foreign_deployment_id":"","local_deployment_id":"","identity_id":"","foreign_trust_root_der":"","local_authority_public_der":"","local_base_epoch":0,"bridge":{"ForeignDeployment":"","LocalDeployment":"","IdentityID":"","ForeignHeadDigest":"","ForeignHeadEpoch":0,"LocalBaseEpoch":0,"LocalAuthoritySig":"","ForeignAuthoritySig":""}}`,
			catalogPrivacyShapeOptions{Nullable: []string{"/bridge/ForeignAuthoritySig"}}), true
	case "agent.root_anchor.registered":
		return shape(`{"tenant_id":"","key_id":"","public_der":"","auth_ref":""}`), true
	case "agent.root_anchor.unprovisioned":
		return shape(`{"tenant_id":"","key_id":"","public_der":"","auth_ref":"","reason":""}`), true
	case "agent.attestor.registered":
		return shape(`{"tenant_id":"","key_id":"","method":"","public_der":""}`), true
	case "acme.account.upserted":
		return shape(`{"seq":1,"id":"","url":"","jwk":{},"contact":[""],"status":"","eab_key_id":""}`,
			catalogPrivacyShapeOptions{
				Optional: []string{"/seq", "/contact", "/eab_key_id"},
				Open:     []string{"/jwk"}, Nullable: []string{"/jwk"},
			}), true
	case "acme.ari.early_renewal_marked":
		return shape(`{"cert_id":""}`), true
	case "acme.certificate.issued":
		return shape(`{"seq":1,"order_id":"","cert_id":"","certificate_pem":"","ari_cert_id":"","not_before":"","not_after":"","fingerprint":"","issued":{"account_url":"","key_thumb":"","serial":"","cert_id":""}}`,
			catalogPrivacyShapeOptions{
				Optional: []string{"/seq", "/ari_cert_id", "/not_before", "/not_after", "/fingerprint", "/issued/key_thumb", "/issued/serial"},
				Nullable: []string{"/certificate_pem"},
			}), true
	case "acme.certificate.revoked":
		return shape(`{"fingerprint":"","serial":"","reason":1,"at":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/serial"}}), true
	case "acme.challenge.validated":
		// A131's device-bound evidence and P12-L2's factory birth grant ride
		// the validated challenge to finalize.
		return shape(`{"challenge_id":"","authz_id":"","order_id":"","challenge_status":"","authz_status":"","order_status":"","attested_key_sha256":"",`+
			`"device_attestation":{"format":"","credential":"","binding":"","public_key_sha256":"","attestation_certificate_sha256":"","trusted_roots_sha256":"","verified_at":""},`+
			`"factory_birth":{"batch_id":"","serial":"","public_key_der":""}}`,
			catalogPrivacyShapeOptions{Optional: []string{"/order_status", "/attested_key_sha256", "/device_attestation", "/factory_birth"}}), true
	case "acme.dns01.plugin.presented", "acme.dns01.plugin.cleaned",
		"acme.dns01.plugin.denied", "acme.dns01.plugin.failed":
		return shape(`{"provider":"","record_name":"","detail":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/detail"}}), true
	case "acme.eab.credential_rotated":
		return shape(`{"key_id":"","predecessor_key_id":"","hmac_key_ref":"","allowed_identifiers":[""],"max_orders":1,"not_after":"","profile":"","rotated_at":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/allowed_identifiers", "/max_orders", "/not_after", "/profile"}}), true
	case "acme.eab.policy_updated":
		return shape(`{"key_id":"","allowed_identifiers":[""],"max_orders":1,"not_after":"","profile":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/allowed_identifiers", "/max_orders", "/not_after", "/profile"}}), true
	case "acme.eab.disabled":
		return shape(`{"key_id":"","disabled":true}`, catalogPrivacyShapeOptions{}), true
	case "acme.email_reply.refused":
		return shape(`{"outcome":"","from_domain":"","challenge_id":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/from_domain", "/challenge_id"}}), true
	case "acme.eab.order_denied":
		return shape(`{"account_url":"","eab_key_id":"","identifiers":[""],"reason":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/identifiers"}}), true
	case "acme.order.created":
		return shape(`{"seq":1,"order":{"id":"","account_url":"","issuance_key":"","domains":[""],"authz_ids":[""],"status":"","auth_mode":"","cert_id":"","replaces":"","profile":"","attested_key_sha256":"","identifier_type":"","created_at":""},"authorizations":[{"id":"","order_id":"","domain":"","identifier_type":"","status":"","created_at":"","challenges":[{"id":"","type":"","token":"","status":"","authz_id":"","email_token_part1_sha256":"","email_response_sha256":"","email_message_id":""}]}]}`,
			catalogPrivacyShapeOptions{Optional: []string{
				"/seq", "/order/issuance_key", "/order/auth_mode", "/order/cert_id", "/order/replaces", "/order/profile", "/order/attested_key_sha256",
				// P15: RFC 8823 email orders.
				"/order/identifier_type", "/authorizations/*/identifier_type",
				"/authorizations/*/challenges/*/email_token_part1_sha256", "/authorizations/*/challenges/*/email_response_sha256",
				"/authorizations/*/challenges/*/email_message_id",
			}}), true
	case "agent.job.receipt.reconciled":
		return shape(`{"agent":"","job_id":1,"kind":"","attempt":1,"outcome":"","current_state_applied":false,"receipt_statement":"","receipt_signature":"","receipt_signer_fingerprint":""}`), true
	case "agent.job.receipt.conflict":
		return shape(`{"agent":"","job_id":1,"attempt":1,"reason":""}`), true
	case "agent.jobs.claimed":
		return shape(`{"agent":"","count":1,"kinds":[""]}`), true
	case "agent.jobs.role_refused":
		return shape(`{"agent":"","roles":[""],"refused_kinds":[""]}`), true
	case "agent.jobs.envelope_refused":
		return shape(`{"agent":"","job_id":1,"kind":""}`), true
	case "agent.jobs.csr_signed":
		return shape(`{"agent":"","job_id":1,"names":[""],"fingerprint":"","old_certificate_checked_against":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/old_certificate_checked_against"}}), true
	case "agent.jobs.key_proof_refused":
		return shape(`{"agent":"","job_id":1,"identity_id":"","fingerprint":"","reason":""}`), true
	case "agent.cert.key_reused":
		return shape(`{"agent":"","serial":"","fingerprint":"","successor_serial":""}`), true
	case "agent.jobs.signed_result_recovered":
		return shape(`{"agent":"","job_id":1,"fingerprint":""}`), true
	case "agent.gateway.server_certificate_signed":
		return shape(`{"agent":"","hosts":[""]}`), true
	case "agent.gateway.session_key_certified":
		return shape(`{"agent":"","job_id":1,"attempt":1}`), true
	case "agent.job.credential.redeemed":
		return shape(`{"agent":"","job_id":1,"attempt":1,"audit_ref":"","ref_names":[""]}`), true
	case "agent.job.credential.redemption_refused":
		return shape(`{"agent":"","job_id":1,"attempt":1,"reason":""}`), true
	case "agent.job.receipt.rejected":
		return shape(`{"agent":"","job_id":1,"outcome":"","reason":"","agent_fingerprint":""}`), true
	case "agent.job.executed":
		return PrivacyPayloadShapeOneOf(
			shape(`{"agent":"","job_id":1,"kind":"","evidence_digest":"","receipt_statement":"","receipt_signature":"","receipt_signer_fingerprint":""}`),
			shape(`{"agent":"","job_id":1,"kind":"","evidence_digest":"","connector":"","target":"","target_id":"","predecessor_fingerprint":"","successor_fingerprint":"","required_agent_id":"","required_agent_role":"","receipt_statement":"","receipt_signature":"","receipt_signer_fingerprint":""}`)), true
	case "agent.job.failed":
		return PrivacyPayloadShapeOneOf(
			shape(`{"agent":"","job_id":1,"detail":"","receipt_statement":"","receipt_signature":"","receipt_signer_fingerprint":""}`),
			shape(`{"agent":"","job_id":1,"detail":"","outcome":"","receipt_statement":"","receipt_signature":"","receipt_signer_fingerprint":""}`)), true
	case "agent.job.ended":
		return PrivacyPayloadShapeOneOf(
			shape(`{"agent_id":"","reason":"","jobs":1}`),
			shape(`{"agent_id":"","job_id":1,"kind":"","reason":"","operator_reason":"","actor":""}`),
			shape(`{"agent":"","job_id":1,"reason":""}`)), true
	case "spiffe.workload.svid_issued_via_agent":
		return shape(`{"agent":"","node":"","selectors":[""],"x509":1,"jwt":1}`), true
	case "agent.identity.issued":
		return shape(`{"agent_id":"","credential_id":"","subject":""}`), true
	case "agent.identity.refused":
		return shape(`{"agent_id":"","reason":""}`), true
	case "agent.identity.revoked":
		return shape(`{"agent_id":"","credentials":1}`), true
	case "ai.query.answered":
		return shape(`{"subject":"","rows":1,"citations":1,"grounded":true}`), true
	case "ai.change_set.drafted":
		return shape(`{"model":"","request_sha256":"","change_set_digest":"","plan_digest":"","refused":true}`), true
	case "attestation.bound":
		return shape(`{"attestation_id":"","credential_id":"","method":""}`), true
	case "attestation.rejected":
		return shape(`{"method":"","error":"","reference":""}`, catalogPrivacyShapeOptions{Optional: []string{"/reference"}}), true
	case "attestation.verified":
		return shape(`{"id":"","method":"","subject":"","selectors":[""],"claims":{"key":""},"verified_at":"","trust_source":""}`,
			catalogPrivacyShapeOptions{DynamicObject: []string{"/claims"}, Nullable: []string{"/claims"}, Optional: []string{"/trust_source"}}), true
	case "auth.rejected":
		return shape(`{"method":"","issuer":"","subject":"","claim":"","reference":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/issuer", "/subject", "/claim", "/reference"}}), true
	case "auth.session.issued":
		return shape(`{"method":"","principal":"","scopes":1}`), true
	case "breakglass.admin_login":
		return shape(`{"actor_id":"","outcome":""}`), true
	case "ca.authority.horizon_alerted":
		return shape(`{"ca_authority_id":"","common_name":"","kind":"","not_after":"","horizon_months":1,"months_remaining":1,"renew_by":"","validity_compressed":true,"dependent_certificates":1}`), true
	case "ca.intermediate_csr.sign_requested":
		return shape(`{"ca_id":"","ceremony_id":"","csr_sha256":""}`), true
	case "ca.intermediate_csr.issued":
		// One event name has mutually exclusive producers: the offline signer-held
		// CSR, the older online signing result, and the signing that keeps the
		// certificate.
		return PrivacyPayloadShapeOneOf(
			shape(`{"ca_id":"","ceremony_id":"","signer_handle":"","csr_sha256":"","offline_root":true}`),
			shape(`{"ca_id":"","ceremony_id":"","serial":"","subject":"","csr_sha256":""}`),
			shape(`{"id":"","ca_id":"","serial":"","subject":"","ceremony_id":"","csr_sha256":"","fingerprint":"","certificate_der":""}`),
			shape(`{"id":"","ca_id":"","serial":"","subject":"","ceremony_id":"","csr_sha256":"","fingerprint":"","certificate_der":"","standing_approval_id":""}`),
		), true
	case "certificate.expiring":
		return shape(`{"certificate_id":"","serial":"","not_after":""}`), true
	case "broker.agent_identity.task_bound":
		return shape(`{"agent_id":"","credential_id":"","task_envelope_digest":""}`), true
	case "pam.terminal.opened", "pam.terminal.closed":
		return shape(`{"session_id":"","terminal_id":"","principal":""}`), true
	case "codesign.keyless.refused":
		return shape(`{"principal":"","reason":"","claimed_san":"","verified_san":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/claimed_san", "/verified_san"}}), true
	case "codesign.keyless.signed":
		return shape(`{"principal":"","fulcio_san":"","fulcio_issuer":"","artifact_type":"","repository_owner_id":"","repository_id":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/repository_owner_id", "/repository_id"}}), true
	case "codesign.refused":
		return shape(`{"principal":"","key":"","reason":""}`), true
	case "codesign.signed":
		return shape(`{"principal":"","key":"","artifact_type":"","digest":"","operation_id":"","artifact_name":"","certificate_serial":"","approved_by":[""]}`,
			catalogPrivacyShapeOptions{Optional: []string{"/operation_id", "/artifact_name", "/certificate_serial", "/approved_by"}}), true
	case "codesign.csr_signed":
		return shape(`{"principal":"","key":"","csr_sha256":""}`), true
	case "codesign.issuance_step":
		return shape(`{"principal":"","key":"","step":"","pem":""}`), true
	case "ca.plugin_issued", "ca.plugin_failed", "ca.plugin_denied":
		return shape(`{"plugin":"","detail":""}`, catalogPrivacyShapeOptions{Optional: []string{"/detail"}}), true
	case "connector.plugin_deployed", "connector.plugin_failed", "connector.plugin_denied":
		return shape(`{"connector":"","target":"","fingerprint":"","detail":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/fingerprint", "/detail"}}), true
	case "connector.host_retry.requested":
		return shape(`{"receipt_id":"","identity_id":"","target_id":"","target_revision":"","fingerprint":"","attempt":1}`), true
	case "connector.rollback.requested":
		return shape(`{"connector":"","target":"","target_id":"","identity_id":"","target_config":{"key":""},"predecessor_fingerprint":"","allow_legacy_object":true,"predecessor_serial":"","successor_fingerprint":"","reason":"","requested_by":"","required_agent_id":"","required_agent_role":""}`,
			catalogPrivacyShapeOptions{
				Optional: []string{
					"/target_id", "/identity_id", "/target_config", "/predecessor_serial",
					"/allow_legacy_object",
					"/successor_fingerprint", "/reason", "/requested_by", "/required_agent_id",
					"/required_agent_role",
				},
				DynamicObject: []string{"/target_config"},
			}), true
	case "endpoint.containment.requested":
		return shape(`{"target_id":"","target_revision":"","identity_id":"","expected_fingerprint":"","required_agent_id":"","reason":"","requested_by":"","outbox_id":1}`), true
	case "connector.takedown.requested":
		return shape(`{"connector":"","target":"","target_id":"","target_revision":"","identity_id":"","fingerprint":"","target_config":{},"reason":"","requested_by":"","idempotency_key":"","outbox_id":1,"receipt_id":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/identity_id"}, DynamicObject: []string{"/target_config"}}), true
	case "endpoint.purge.requested":
		return shape(`{"target_id":"","target_revision":"","identity_id":"","expected_fingerprint":"","required_agent_id":"","connector":"","target":"","target_config":{},"reason":"","requested_by":"","idempotency_key":"","outbox_id":1,"receipt_id":""}`,
			catalogPrivacyShapeOptions{DynamicObject: []string{"/target_config"}}), true
	case "ct.submission.delivered":
		return shape(`{"capability":"","submission_id":"","log_url":"","entry_type":"","leaf_sha256_fingerprint":"","subject":"","serial_number":"","delivered_at":""}`), true
	case "ct.submission.queued":
		return shape(`{"capability":"","requested_by":"","queued_at":"","submission_ids":[""],"outbox_keys":[""],"logs":[""],"fingerprints":[""],"payloads":[{"capability":"","submission_id":"","log_url":"","entry_type":"","leaf_der":"","chain_der":[""],"leaf_sha256_fingerprint":"","subject":"","serial_number":"","requested_by":"","idempotency_key":"","allow_private_endpoint":true,"private_egress_cidrs":[""],"submission_profile":"","operator_correlation_ref":"","queued_at":"","log_public_key":"","certificate_sha256_fingerprint":""}]}`,
			catalogPrivacyShapeOptions{
				Optional: []string{
					"/requested_by", "/payloads", "/payloads/*/chain_der", "/payloads/*/requested_by",
					"/payloads/*/allow_private_endpoint", "/payloads/*/private_egress_cidrs",
					"/payloads/*/submission_profile", "/payloads/*/operator_correlation_ref",
					"/payloads/*/log_public_key", "/payloads/*/certificate_sha256_fingerprint",
				},
				Nullable: []string{"/payloads/*/leaf_der"},
			}), true
	case "discovery.found":
		return shape(`{"source":"","ref":"","kind":"","provenance":""}`), true
	case "discovery.network_target_blocked", "discovery.ssh_target_blocked":
		return shape(`{"run_id":"","source_id":"","target":"","reason":""}`), true
	case "dynsecret.lease.revoked":
		return shape(`{"lease":"","provider":"","role":"","backend_ref":"","state":""}`), true
	case "ephemeral.issued":
		return shape(`{"subject":"","method":"","ttl_seconds":1,"not_after":"","recovered":true}`), true
	case "history.tenant_data_rewrite.continuity":
		return shape(`{"jws":""}`), true
	case "issuance.host_renewal_dispatched":
		return shape(`{"identity_id":"","target_id":"","target_name":"","connector":"","dns_names":[""],"ip_addresses":[""],"custody":"","detail":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/ip_addresses"}}), true
	case "issuance.profile_evaluated":
		return shape(`{"profile":"","version":1,"decision":"","reason":"","protocol":"","identity_id":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/reason", "/protocol", "/identity_id"}}), true
	case "revocation.probe.requested":
		return shape(`{"bucket":"","requested_by":""}`), true
	case "issuance.server_side_keygen":
		return shape(`{"identity_id":"","name":"","detail":"","successor":""}`), true
	case "cmdb.certificate_export.requested":
		return shape(`{"id":"","certificate_id":"","fingerprint":"","binding_id":"","binding_digest":"","requested_by":""}`, catalogPrivacyShapeOptions{Optional: []string{"/requested_by"}}), true
	case "cmdb.certificate_export.verified":
		return shape(`{"operation_id":"","binding_id":"","binding_digest":"","certificate_id":"","fingerprint":"","certificate_status":"","sys_id":"","values_digest":"","checked_at":""}`), true
	case "application.ticket_requested":
		return shape(`{"id":"","selection":{"application_id":"","review_id":"","case_id":"","scope_digest":"","action":""},"binding_digest":""}`), true
	case "application.ticket_stopped":
		return shape(`{"request_id":"","reason":""}`), true
	case "itsm.ticket.requested":
		return shape(`{"id":"","instance_url":"","table":"","token_ref":"","short_description":"","description":"","category":"","urgency":"","impact":"","correlation_id":"","allow_private_endpoint":true,"private_egress_cidrs":[""],"requested_by":"","certificate_id":"","incident_id":""}`,
			catalogPrivacyShapeOptions{Optional: []string{
				"/certificate_id", "/incident_id", "/description", "/category", "/urgency", "/impact", "/correlation_id",
				"/allow_private_endpoint", "/private_egress_cidrs", "/requested_by",
			}}), true
	case "itsm.ticket.close_requested":
		return shape(`{"ticket_id":"","instance_url":"","table":"","token_ref":"","correlation_id":"","close_notes":"","allow_private_endpoint":true,"private_egress_cidrs":[""],"system":"","transition":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/correlation_id", "/allow_private_endpoint", "/private_egress_cidrs", "/system", "/transition"}}), true
	case "lifecycle.renewal.deferred":
		return shape(`{"reason":"","deferred_at":"","window_open":""}`), true
	case "mcp.tool.call":
		return shape(`{"caller":"","tool":"","scope":"","citations":1,"outcome":""}`), true
	case "mcp.tool.denied":
		return shape(`{"caller":"","tool":"","reason":""}`), true
	case "mcp.tool.ratelimited":
		return shape(`{"caller":"","tool":""}`), true
	case "mcp.tool.rest":
		return shape(`{"caller":"","tool":"","method":"","path":"","status":1}`), true
	case "mcp.tool.rest.started":
		return shape(`{"caller":"","tool":"","method":"","path":""}`), true
	case "mcp.tool.rest.proposed":
		return shape(`{"caller":"","tool":"","approval_request_id":""}`), true
	case "mcp.tool.proposed":
		return shape(`{"caller":"","tool":"","identity_id":"","approval_request_id":""}`), true
	case "mcp.tool.write":
		// Earlier MCP writes issued from a named CA authority and recorded the
		// serial; MCP writes now request a lifecycle identity's transition.
		return PrivacyPayloadShapeOneOf(
			shape(`{"caller":"","tool":"","authority_id":"","serial":"","reason":""}`),
			shape(`{"caller":"","tool":"","identity_id":"","transition":"","reason":""}`),
		), true
	case "mdm.intune_scep_challenge", "mdm.intune_scep_challenge.replay_rejected":
		return shape(`{"decision":"","reason":"","transaction_id":"","nonce":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/reason", "/transaction_id", "/nonce"}}), true
	case "policy.abac.decision":
		return shape(`{"permission":"","action":"","actor":"","subject":"","profile":"","issuer":"","project":"","deny":true,"reason":"","error":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/action", "/actor", "/subject", "/profile", "/issuer", "/project", "/reason", "/error"}}), true
	case "policy.decision":
		return shape(`{"action":"","profile":"","actor":"","allow":true,"reason":"","error":"","subject":"","request":{"common_name":"","dns_names":[""],"ip_addresses":[""],"email_addresses":[""],"uris":[""],"lifetime_hours":1,"key":{"algorithm":"","bits":1},"issuer":{"source":"","id":"","name":""},"owner":{"named":true,"id":"","name":"","kind":"","team":"","environment":"","service":"","application_id":"","business_unit":""},"tags":[""],"source":"","requester_roles":[""],"destination":{"connector":"","target":""}}}`,
			catalogPrivacyShapeOptions{Optional: []string{"/profile", "/actor", "/reason", "/error", "/subject", "/request",
				"/request/common_name", "/request/dns_names", "/request/ip_addresses", "/request/email_addresses", "/request/uris", "/request/lifetime_hours", "/request/key", "/request/key/algorithm", "/request/key/bits", "/request/issuer", "/request/issuer/source", "/request/issuer/id", "/request/issuer/name", "/request/owner/id", "/request/owner/name", "/request/owner/kind", "/request/owner/team", "/request/owner/environment", "/request/owner/service", "/request/owner/application_id", "/request/owner/business_unit", "/request/tags", "/request/source", "/request/requester_roles", "/request/destination", "/request/destination/connector", "/request/destination/target"}}), true
	case "policy.version.authored":
		return shape(`{"id":"","kind":"","module":"","module_sha256":"","package":"","query":"","description":"","change_ref":"","evidence_refs":[""],"author":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/description", "/change_ref", "/evidence_refs", "/author"}}), true
	case "policy.version.activated":
		return shape(`{"id":"","kind":"","reason":"","evidence_refs":[""],"activated_by":"","previous_id":"","previous_module":"","previous_module_sha256":"","previous_package":"","previous_query":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/evidence_refs", "/activated_by", "/previous_id", "/previous_module", "/previous_module_sha256", "/previous_package", "/previous_query"}}), true
	case "policy.version.rolled_back":
		return shape(`{"id":"","kind":"","reason":"","evidence_refs":[""],"rolled_back_by":"","rollback_to_id":"","rollback_to_module":"","rollback_to_module_sha256":"","rollback_to_package":"","rollback_to_query":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/evidence_refs", "/rolled_back_by"}}), true
	case "policy.dry_run.evaluated":
		return shape(`{"kind":"","valid":true,"module_sha256":"","allow":true,"deny":true,"reason":"","error":"","input_summary":{"action":"","permission":"","profile":"","subject":"","actor":"","tenant_id":""},"idempotency_key":""}`,
			catalogPrivacyShapeOptions{Optional: []string{
				"/reason", "/error", "/input_summary/action", "/input_summary/permission",
				"/input_summary/profile", "/input_summary/subject", "/input_summary/actor",
			}}), true
	case "privacy.subject.exported":
		return shape(`{"caller":"","subject_ref":"","records":1,"truncated":[""]}`,
			catalogPrivacyShapeOptions{Optional: []string{"/truncated"}}), true
	case "pkisecret.issued", "secret.imported", "secret.rotation.completed", "secret.rotation.queued",
		"secret.rotation_schedule.completed", "secret.rotation_schedule.queued", "secret.sync.requested":
		return shape(`{"name":"","version":1}`), true
	case "profile.edit_approval.approved":
		return shape(`{"id":"","approver":"","requester":"","resource":"","sole_operator":true}`,
			catalogPrivacyShapeOptions{Optional: []string{"/sole_operator"}}), true
	case "profile.edit_approval.denied":
		return shape(`{"id":"","approver":"","requester":"","resource":"","reason":"","withdrawn":true}`,
			catalogPrivacyShapeOptions{Optional: []string{"/withdrawn"}}), true
	case "profile.edit_approval.refused":
		return shape(`{"id":"","approver":"","reason":""}`), true
	case "profile.edit_approval.requested":
		return shape(`{"request":{"id":"","tenant_id":"","kind":"","resource":"","requester":"","required_approvals":1,"approvals":[{"approver":"","decision":"","at":""}],"state":"","credential_id":"","payload":{},"created_at":"","expires_at":""},"name":"","spec":{},"restored_from_version":1,"restore_reason":"","expected_active_version":1}`,
			catalogPrivacyShapeOptions{
				Optional: []string{"/request/credential_id", "/request/payload", "/restored_from_version", "/restore_reason", "/expected_active_version"},
				Open:     []string{"/request/payload", "/spec"}, Nullable: []string{"/request/payload", "/spec"},
			}), true
	case "protocol.cmp.enroll", "protocol.scep.enroll":
		return shape(`{"op":"","decision":"","reason":"","transaction_id":"","profile":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/reason", "/transaction_id", "/profile"}}), true
	case "protocol.est.cacerts", "protocol.est.serverkeygen", "protocol.est.simpleenroll", "protocol.est.simplereenroll",
		"protocol.est.est-enroll", "protocol.est.est-reenroll", "protocol.est.est-serverkeygen":
		return shape(`{"op":"","decision":"","reason":"","profile":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/reason", "/profile"}}), true
	case "protocol.eval_profile.activated":
		return shape(`{"profile":"","protocols":[""]}`), true
	case "protocol.issued":
		return shape(`{"protocol":"","serial":"","decision":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/serial"}}), true
	case "protocol.revoked":
		return shape(`{"protocol":"","serial":"","reason_code":1,"decision":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/serial"}}), true
	case "protocol.scep.issuance.observed", "protocol.scep.request.observed":
		return shape(`{"transaction_id":"","device_serial":"","profile":"","enrollment_authorized":true,"outcome":"","detail":"","certificate_serial":"","certificate_fingerprint":"","certificate_not_after":""}`,
			catalogPrivacyShapeOptions{Optional: []string{
				"/profile", "/enrollment_authorized", "/detail", "/certificate_serial", "/certificate_fingerprint", "/certificate_not_after",
			}}), true
	case "rca.evidence.gathered":
		return shape(`{"subject":"","items":1}`), true
	case "rotation.completed", "rotation.failed", "rotation.queued", "rotation.retire_pending",
		"rotation.rollback_failed", "rotation.rolled_back", "rotation.staged":
		return shape(`{"key":"","phase":""}`), true
	case "secret.access":
		return shape(`{"principal":"","path":"","action":"","decision":""}`), true
	case "secret.access.denied":
		return shape(`{"principal":"","path":"","reason":""}`), true
	case "secret.deleted_purged":
		return shape(`{"name":"","reason":""}`), true
	case "secret.scan_hook.refused":
		return PrivacyPayloadShapeOneOf(
			shape(`{"hook_id":"","delivery":"","reason":""}`),
			shape(`{"hook_id":"","delivery":"","reason":"","coalesced":""}`)), true
	case "secret.purged", "secretscli.fetch", "secretscli.set":
		return shape(`{"path":""}`), true
	case "secret.share.viewed", "secret.shared":
		return shape(`{"share_id":"","token_sha256":""}`), true
	case "secret.sync.delivered":
		return PrivacyPayloadShapeOneOf(
			shape(`{"key":"","target":""}`),
			shape(`{"id":"","attempts":1,"remote_version":""}`,
				catalogPrivacyShapeOptions{Optional: []string{"/remote_version"}}),
		), true
	case "secret.sync.enqueued":
		return shape(`{"key":"","target":""}`), true
	case "secret.sync.receiver_settled":
		return shape(`{"id":"","tenant_epoch":"","outbox_id":1,"receiver_io_starts":1,"method":"","actor":"","detail":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/actor"}}), true
	case "secret.version.written":
		return PrivacyPayloadShapeOneOf(
			shape(`{"path":"","version":1,"sealed":"","envelope":{"format":"","version":1,"wrapped_dek":"","dek_nonce":"","nonce":"","ciphertext":""}}`,
				catalogPrivacyShapeOptions{
					Optional: []string{"/envelope/format", "/envelope/version"},
					Nullable: []string{
						"/sealed", "/envelope/wrapped_dek", "/envelope/dek_nonce",
						"/envelope/nonce", "/envelope/ciphertext",
					},
				}),
			shape(`{"path":"","version":1,"envelope":{"format":"","version":1,"wrapped_dek":"","dek_nonce":"","nonce":"","ciphertext":""}}`,
				catalogPrivacyShapeOptions{
					Optional: []string{"/envelope/format", "/envelope/version"},
				}),
			shape(`{"name":"","version":1,"sealed":"","written_at":"","recovered_from_version":1}`,
				catalogPrivacyShapeOptions{
					Optional: []string{"/recovered_from_version"}, Nullable: []string{"/sealed"},
				}),
		), true
	case "secretscan.finding":
		return shape(`{"scanner":"","rule":"","file":"","ref":""}`), true
	case "secretscli.inject":
		return shape(`{"vars":[""]}`), true
	case "spiffe.svid.issued":
		// The certificate and its host were added later, and a token has none.
		return shape(`{"type":"","spiffe_id":"","ca_id":"","host":"","entry_digest":"","serial":"","not_after":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/ca_id", "/host", "/entry_digest", "/serial", "/not_after"}}), true
	case "spiffe.workload_api.local_socket_used":
		return shape(`{"type":"","detail":""}`), true
	case "ssh.attested_cert.issued":
		return shape(`{"key_id":"","serial":1,"method":"","subject":"","approver":"","principals":[""],"critical_options":{"key":""}}`,
			catalogPrivacyShapeOptions{DynamicObject: []string{"/critical_options"}, Nullable: []string{"/critical_options"}}), true
	case "ssh.cert.issued":
		// principal_names and the validity window were added later; earlier
		// history carries only the principal count.
		return shape(`{"type":"","key_id":"","serial":1,"principals":1,"principal_names":[""],"valid_after":"","valid_before":"","profile":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/principal_names", "/valid_after", "/valid_before"}}), true
	case "ssh.cert.revoked":
		return shape(`{"serial":1,"key_id":"","reason":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/serial", "/key_id", "/reason"}}), true
	case "ssh.host.retired":
		return shape(`{"id":"","tenant_id":"","host":"","source_id":"","run_id":"","identity_id":"","reason":"","status":"","recorded_at":""}`,
			catalogPrivacyShapeOptions{Optional: []string{"/source_id", "/run_id", "/identity_id", "/reason"}}), true
	case "ssh.krl.timestamps.enabled":
		return shape(`{"format":""}`), true
	case "ssh.krl.adopted":
		// One part of a predecessor KRL adopted by a replacement control plane
		// (A110); each list is present only when that part carries entries.
		return shape(`{"adoption_id":"","predecessor_version":1,"part":1,"parts":1,"serial_ranges":[{"lo":1,"hi":1}],"key_ids":[""],"keys":[""],"key_sha1":[""],"key_sha256":[""],"scopes":[{"ca_key":"","serial_ranges":[{"lo":1,"hi":1}],"key_ids":[""]}]}`,
			catalogPrivacyShapeOptions{Optional: []string{"/serial_ranges", "/key_ids", "/keys", "/key_sha1", "/key_sha256", "/scopes", "/scopes/*/serial_ranges", "/scopes/*/key_ids"}}), true
	case "ssh.krl.adoption.reset":
		// A signed reset that took one adopted list out of the served KRL (C0463).
		return shape(`{"adoption_id":"","release_sha256":"","reset":"","not_after":"","reset_by":""}`), true
	case "ssh.trust_rollout.recorded":
		return shape(`{"id":"","tenant_id":"","source_id":"","target_hosts":[""],"candidate_ca_fingerprint":"","reload_command":"","health_command":"","rollback_plan":"","status":"","confirmed":true,"recorded_at":""}`), true
	case "ssh.trust.added", "ssh.trust.removed", "ssh.trust.rollback_failed", "ssh.trust.rolled_back":
		return shape(`{"detail":""}`), true
	case "transit.decrypt", "transit.encrypt", "transit.hmac", "transit.key.created",
		"transit.key.rotated", "transit.key.trimmed", "transit.key.deleted", "transit.rewrap", "transit.sign", "transit.verify":
		return shape(`{"key":""}`), true
	case "tsa.timestamp.issued":
		return shape(`{"serial":1,"gen_time":""}`), true
	case "vault.compat.mount.disabled", "vault.compat.mount.enabled":
		return shape(`{"path":"","type":"","description":"","options":{"key":""}}`,
			catalogPrivacyShapeOptions{
				Optional: []string{"/description", "/options"}, DynamicObject: []string{"/options"},
				Nullable: []string{"/options"},
			}), true
	case "vault.compat.policy.deleted", "vault.compat.policy.put":
		return shape(`{"name":"","policy":""}`), true
	default:
		return PrivacyPayloadShape{}, false
	}
}

func endpointContainmentRequestedV2PrivacyPayloadShape() PrivacyPayloadShape {
	return catalogPrivacyPayloadShape(`{"target_id":"","target_revision":"","identity_id":"","expected_fingerprint":"","required_agent_id":"","connector":"","target":"","reason":"","requested_by":"","idempotency_key":"","outbox_id":1,"receipt_id":""}`,
		catalogPrivacyShapeOptions{})
}

// The v1 AI answer has a retained four-field payload. Its v2 successor records
// the interpreted time window and whether the bounded result was complete.
// Keeping the shapes separate lets old history remain valid without widening v1.
func aiQueryAnsweredV2PrivacyPayloadShape() PrivacyPayloadShape {
	return catalogPrivacyPayloadShape(`{"subject":"","rows":1,"citations":1,"grounded":true,"sufficient":true,"expiry_days":1,"window_after":"","window_before":"","truncated":false}`, catalogPrivacyShapeOptions{})
}

func aiQueryAnsweredV3PrivacyPayloadShape() PrivacyPayloadShape {
	return catalogPrivacyPayloadShape(`{"subject":"","rows":1,"citations":1,"grounded":true,"sufficient":true,"expiry_days":1,"window_after":"","window_before":"","truncated":false,"plan":"","clauses":[""],"count":1,"counted":true}`, catalogPrivacyShapeOptions{})
}

func caHorizonAlertedV2PrivacyPayloadShape() PrivacyPayloadShape {
	return catalogPrivacyPayloadShape(`{"ca_authority_id":"","common_name":"","kind":"","not_after":"","horizon_months":1,"months_remaining":1,"renew_by":"","validity_compressed":true,"dependent_certificates":1,"alert_kind":"","alert_detail":"","severity":"","expiry_unknown":true,"truncated_leaves":1}`,
		catalogPrivacyShapeOptions{Optional: []string{"/expiry_unknown", "/truncated_leaves"}})
}
