// SPDX-License-Identifier: BUSL-1.1

package transport

import (
	"encoding/json"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
)

// A host that takes over a certificate file a scan found first proves that it holds the
// key of the certificate it reported. A certificate is public, so the report is no proof.

// ExecutorKindHeldKeyProof is how an agent's executor census announces that it signs with
// the key file it is about to replace. No job has this kind: the proof travels with the
// signing request of a renewal.
const ExecutorKindHeldKeyProof = "endpoint.prove_key"

// HeldKeyDemand is what a job asks the host to prove. The control plane writes all of it
// into the job; the host adds only its signature.
type HeldKeyDemand struct {
	CertificateSHA256 string `json:"certificate_sha256"`
	SPKISHA256        string `json:"spki_sha256,omitempty"`
	Issuer            string `json:"issuer,omitempty"`
	// IssuerSignatureRequired says that nobody confirmed this site, so the certificate must
	// also carry the signature of a known certificate of its issuer.
	IssuerSignatureRequired bool `json:"issuer_signature_required,omitempty"`
	// Organization and Agent bind a proof to the one host that was asked.
	Organization string `json:"organization,omitempty"`
	Agent        string `json:"agent,omitempty"`
}

// HeldKeyProof is the reported certificate and the signature its key made.
type HeldKeyProof struct {
	CertificateDER []byte `json:"certificate_der"`
	Signature      []byte `json:"signature"`
}

// HeldKeyStatement is what the host signs for one signing request: the organization, the
// job, the claim, the agent and the digest of the new certificate request. A proof made for
// another of any of these is refused.
func HeldKeyStatement(demand HeldKeyDemand, jobID int64, attempt int, csrDER []byte) []byte {
	// Marshaling a struct of strings and numbers cannot fail.
	statement, _ := json.Marshal(struct {
		Organization string `json:"organization"`
		Agent        string `json:"agent"`
		JobID        int64  `json:"job_id"`
		Attempt      int    `json:"attempt"`
		Certificate  string `json:"certificate_sha256"`
		Request      string `json:"request_sha256"`
	}{demand.Organization, demand.Agent, jobID, attempt, demand.CertificateSHA256, crypto.SHA256Hex(csrDER)})
	return statement
}

// The fixed reports of a host that could not give its proof. A repetition of the same job
// meets the same files, so each ends the job; see HostRefusalAdvice.
const (
	HostHeldKeyNotHeldDetail     = "this host does not hold the key of the certificate that it reported"
	HostHeldKeyChangedDetail     = "the certificate file on this host no longer holds the certificate that the scan reported"
	HostHeldKeyUnreadableDetail  = "this host could not read one certificate file and one key file for the proof that it holds the key"
	HostHeldKeyEncryptedDetail   = "the key file on this host is encrypted, so this host cannot prove that it holds the key"
	HostHeldKeyRefusedDetail     = "the control plane did not accept the proof that this host holds the key of the certificate that it reported"
	HostHeldKeyUnsupportedDetail = "this agent build or connector cannot prove that the host holds the key of the certificate that it reported"
)

// HeldKeyUnvouchedReason begins the reason of a refusal where the host did hold the key and
// only nobody vouches for the certificate. That is a question for a person, not an incident.
const HeldKeyUnvouchedReason = "the host holds the key of the certificate that it reported, but no authority that you know signed it"

const heldKeyRefusedReason = "HOST_HELD_KEY_NOT_PROVEN"

// HeldKeyRefusedError refuses a signing request whose proof is missing or wrong.
func HeldKeyRefusedError(message string) error {
	s := status.New(codes.PermissionDenied, message)
	detailed, err := s.WithDetails(&errdetails.ErrorInfo{Domain: "trstctl.agent", Reason: heldKeyRefusedReason})
	if err != nil {
		return s.Err()
	}
	return detailed.Err()
}

// IsHeldKeyRefused recognizes that refusal.
func IsHeldKeyRefused(err error) bool {
	s, ok := status.FromError(err)
	if !ok || s.Code() != codes.PermissionDenied {
		return false
	}
	for _, detail := range s.Details() {
		if info, ok := detail.(*errdetails.ErrorInfo); ok && info.Domain == "trstctl.agent" {
			return info.Reason == heldKeyRefusedReason
		}
	}
	return false
}
