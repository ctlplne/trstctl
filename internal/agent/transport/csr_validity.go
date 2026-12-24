// SPDX-License-Identifier: BUSL-1.1

package transport

import (
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// HostRenewNoRetainedKeyDetail is the fixed report a host agent sends when the
// control plane has signed for this job and the host no longer has the key of that
// request: the attempt cannot continue and retrying the same job cannot change that.
const HostRenewNoRetainedKeyDetail = "a reclaimed host issuance has no retained subject key; it will not generate another key for this job"

// HostRenewNoExecProfileDetail is the fixed report of a host agent that has no exec profile for
// file and reload deploys.
const HostRenewNoExecProfileDetail = "this agent has no host exec profile configured for file and reload deploys"

// HostRenewSlotBusyDetail is the fixed report a host agent sends when the
// target's pending-key slot holds another job's key, so this job stopped
// before generating its own.
const HostRenewSlotBusyDetail = "the encrypted pending host key belongs to another job or cannot be read"

// HostRenewCertificateExpiredDetail is the fixed report a host agent sends when
// the certificate signed for its job expired before the host could install it.
// The host keeps the certificate it serves; retrying the same job cannot help,
// because one job has one certificate.
const HostRenewCertificateExpiredDetail = "the certificate signed for this job expired before the host could install it; the host kept its current certificate"

const jobSignedOtherRequestReason = "HOST_JOB_HAS_ANOTHER_REQUEST"

// JobSignedOtherRequestError refuses a second signing request on one durable job: the first
// one may have a certificate, and one job never gets two.
func JobSignedOtherRequestError() error {
	s := status.New(codes.PermissionDenied,
		"this durable host job has already had a different CSR signed; recover its retained key and result or start a new reviewed job")
	detailed, err := s.WithDetails(&errdetails.ErrorInfo{Domain: "trstctl.agent", Reason: jobSignedOtherRequestReason})
	if err != nil {
		return s.Err()
	}
	return detailed.Err()
}

// IsJobSignedOtherRequest recognizes that refusal. A control plane from before it had a
// typed reason sends only the code, which it uses for this and for a claim that was lost.
func IsJobSignedOtherRequest(err error) bool {
	s, ok := status.FromError(err)
	if !ok || s.Code() != codes.PermissionDenied {
		return false
	}
	for _, detail := range s.Details() {
		if info, ok := detail.(*errdetails.ErrorInfo); ok && info.Domain == "trstctl.agent" {
			return info.Reason == jobSignedOtherRequestReason
		}
	}
	return true
}

// CSRValidityRefusalDetail is a fixed public report, never remote error text.
const CSRValidityRefusalDetail = "the control plane refused this host request because the certificate profile signed-validity limits were not met"

func CSRValidityRefusalError() error {
	s := status.New(codes.FailedPrecondition, CSRValidityRefusalDetail)
	detailed, err := s.WithDetails(&errdetails.ErrorInfo{Domain: "trstctl.agent", Reason: "CERTIFICATE_PROFILE_VALIDITY_REFUSED"})
	if err != nil {
		return s.Err()
	}
	return detailed.Err()
}

// IsCSRValidityRefusal recognizes a typed status across the RPC boundary. A
// matching phrase, unrelated status, or upstream metadata is not a diagnosis.
func IsCSRValidityRefusal(err error) bool {
	s, ok := status.FromError(err)
	if !ok || s.Code() != codes.FailedPrecondition {
		return false
	}
	for _, detail := range s.Details() {
		if info, ok := detail.(*errdetails.ErrorInfo); ok && info.Domain == "trstctl.agent" && info.Reason == "CERTIFICATE_PROFILE_VALIDITY_REFUSED" {
			return true
		}
	}
	return false
}
