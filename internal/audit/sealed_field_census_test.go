// SPDX-License-Identifier: BUSL-1.1

package audit_test

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/events"
	_ "trstctl.com/trstctl/internal/kmip"
	_ "trstctl.com/trstctl/internal/projections"
)

// publicByteFields are the []byte payload fields that audit readers may see:
// certificates, public keys, signatures, digests and attestation evidence. The
// invitation and passkey views remove their own verifiers, and "payload" is
// withheld when the body in it holds sealed material. A new []byte field must be
// named so that sealedValueField withholds it, or be listed here after review.
var publicByteFields = words(`acceptance_digest active_certificate_der anchor_pem public_key_der attestation_certificate_sha256 binding ca_certificate_der cert_der certificate_der certificate_pem code_hash command_digest credential credential_id crl_der cross_certificate_der csr_der der hashed_message issuance_response issuer_certificate_der issuer_der log_public_key new_signed_by_previous_der operational_der payload policy_document previous_certificate_der previous_signed_by_new_der probe public_ca_key public_der public_key public_key_sha256 role_digest signature signed_entry_timestamp target_certificate_der trust_anchor_pem trusted_roots_sha256 tsa_cert user_handle`)

// publicNamedFields carry a telling word in their name and are not material.
var publicNamedFields = words(`cipher cipher_suite cipher_suites original_cipher containers_rewrapped files_rewrapped history_events_rewrapped encryption_provider wrapper_id wrapper_kind next_wrapper_id next_wrapper_kind predecessor_ciphertext_sha256 seal seal_idempotency_key seal_request_binding sealed_at sealed_sha256 sealed_tenants_not_opened unsealed_at`)

func words(list string) map[string]bool {
	set := map[string]bool{}
	for _, word := range strings.Fields(list) {
		set[word] = true
	}
	return set
}

func TestEverySealedPayloadFieldIsWithheldFromAuditViews(t *testing.T) {
	unreviewed := map[string][]string{}
	named := 0
	for _, field := range events.PrivacyPayloadFields() {
		lower := strings.ToLower(field.Name)
		telling := strings.Contains(lower, "seal") || strings.Contains(lower, "cipher") ||
			strings.Contains(lower, "wrap") || strings.Contains(lower, "encrypt")
		if audit.SealedValueField(field.Name) {
			named++
			continue
		}
		if field.Bytes && !publicByteFields[field.Name] {
			unreviewed["bytes "+field.Name] = append(unreviewed["bytes "+field.Name], field.EventType+field.Path)
		}
		if telling && !publicNamedFields[field.Name] {
			unreviewed["name "+field.Name] = append(unreviewed["name "+field.Name], field.EventType+field.Path)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(unreviewed)) {
		slices.Sort(unreviewed[key])
		t.Errorf("%s: not withheld and not reviewed: %v", key, unreviewed[key][:min(3, len(unreviewed[key]))])
	}
	if named < 10 {
		t.Fatalf("only %d sealed fields found; the payload catalog is not loaded", named)
	}
}
