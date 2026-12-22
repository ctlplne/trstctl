// SPDX-License-Identifier: BUSL-1.1

package transport

import (
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// HostRenewNoRetainedKeyDetail is the fixed report a host agent sends when a
// reclaimed issuance finds no retained subject key for the job: the attempt
// cannot continue and retrying the same job cannot change that.
const HostRenewNoRetainedKeyDetail = "a reclaimed host issuance has no retained subject key; it will not generate another key for this job"

// HostRenewSlotBusyDetail is the fixed report a host agent sends when the
// target's pending-key slot holds another job's key, so this job stopped
// before generating its own.
const HostRenewSlotBusyDetail = "the encrypted pending host key belongs to another job or cannot be read"

// HostRenewCertificateExpiredDetail is the fixed report a host agent sends when
// the certificate signed for its job expired before the host could install it.
// The host keeps the certificate it serves; retrying the same job cannot help,
// because one job has one certificate.
const HostRenewCertificateExpiredDetail = "the certificate signed for this job expired before the host could install it; the host kept its current certificate"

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
