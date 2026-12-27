// SPDX-License-Identifier: BUSL-1.1

package api

import "net/http"

// The codes of a signing request refused before anybody is asked to approve it.
const (
	CodeSigningPolicyDenied           = "policy_denied"
	CodeSigningCertificateExpired     = "key_certificate_expired"
	CodeSigningCertificateNotYetValid = "key_certificate_not_yet_valid"
	CodeSigningCertificateRevoked     = "key_certificate_revoked"
	CodeSigningKeyDisabled            = "key_disabled"
	CodeSigningKeyCompromised         = "key_compromised"
	CodeSigningKeyRetiredCode         = "key_retired"
	CodeSigningKeyExists              = "key_exists"
	CodeSigningCertificateNeeded      = "certificate_needed"
	CodeSigningAlgorithmUnsupported   = "unsupported_algorithm"
)

// CodeSigningRefusal is a signing request that cannot succeed, so it is
// refused at once and no approval is asked for. Its code says which check
// refused it, and its detail says what to do.
type CodeSigningRefusal struct {
	Code   string
	Detail string
}

func (e *CodeSigningRefusal) Error() string { return e.Code + ": " + e.Detail }

// problem renders the refusal: a denial by policy is a 403, a key or
// certificate state the caller can repair is a 409.
func (e *CodeSigningRefusal) problem() *apiError {
	status := http.StatusConflict
	if e.Code == CodeSigningPolicyDenied {
		status = http.StatusForbidden
	}
	refusal := errStatus(status, e.Error())
	refusal.ext = map[string]any{"code": e.Code}
	return refusal
}
