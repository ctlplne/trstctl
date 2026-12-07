// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

const (
	// maxDigestLen bounds an accepted digest (SHA-512 is 64 bytes).
	maxDigestLen = 64
	// maxPureMessageLen bounds a HASH_NONE request: the whole TBS of a
	// certificate, CRL or OCSP response crosses the boundary for a pure
	// post-quantum signature. A CRL with many entries fits well inside it.
	maxPureMessageLen = 256 << 10
	// maxSignOperationIDLen bounds journal AAD and request parsing. Durable
	// control-plane IDs are short UUID-derived strings.
	maxSignOperationIDLen = 256
)

func algorithmFromProto(a signerpb.Algorithm) (crypto.Algorithm, error) {
	switch a {
	case signerpb.Algorithm_ALGORITHM_RSA_2048:
		return crypto.RSA2048, nil
	case signerpb.Algorithm_ALGORITHM_RSA_3072:
		return crypto.RSA3072, nil
	case signerpb.Algorithm_ALGORITHM_RSA_4096:
		return crypto.RSA4096, nil
	case signerpb.Algorithm_ALGORITHM_ECDSA_P256:
		return crypto.ECDSAP256, nil
	case signerpb.Algorithm_ALGORITHM_ECDSA_P384:
		return crypto.ECDSAP384, nil
	case signerpb.Algorithm_ALGORITHM_ECDSA_P521:
		return crypto.ECDSAP521, nil
	// These historical wire enum names predate PQC moving into the free core.
	// Keep their numbers stable for persisted signer keys and older clients.
	case signerpb.Algorithm_ALGORITHM_LICENSED_1:
		return crypto.Algorithm("ML-DSA-44"), nil
	case signerpb.Algorithm_ALGORITHM_LICENSED_2:
		return crypto.Algorithm("ML-DSA-65"), nil
	case signerpb.Algorithm_ALGORITHM_LICENSED_3:
		return crypto.Algorithm("ML-DSA-87"), nil
	case signerpb.Algorithm_ALGORITHM_LICENSED_4:
		return crypto.Algorithm("SLH-DSA-SHA2-128s"), nil
	case signerpb.Algorithm_ALGORITHM_LICENSED_5:
		return crypto.Algorithm("SLH-DSA-SHA2-128f"), nil
	case signerpb.Algorithm_ALGORITHM_LICENSED_6:
		return crypto.Algorithm("SLH-DSA-SHA2-192s"), nil
	case signerpb.Algorithm_ALGORITHM_LICENSED_7:
		return crypto.Algorithm("SLH-DSA-SHA2-256s"), nil
	default:
		return "", status.Errorf(codes.InvalidArgument, "unsupported algorithm %v", a)
	}
}

func algorithmToProto(a crypto.Algorithm) signerpb.Algorithm {
	switch a {
	case crypto.RSA2048:
		return signerpb.Algorithm_ALGORITHM_RSA_2048
	case crypto.RSA3072:
		return signerpb.Algorithm_ALGORITHM_RSA_3072
	case crypto.RSA4096:
		return signerpb.Algorithm_ALGORITHM_RSA_4096
	case crypto.ECDSAP256:
		return signerpb.Algorithm_ALGORITHM_ECDSA_P256
	case crypto.ECDSAP384:
		return signerpb.Algorithm_ALGORITHM_ECDSA_P384
	case crypto.ECDSAP521:
		return signerpb.Algorithm_ALGORITHM_ECDSA_P521
	case crypto.Algorithm("ML-DSA-44"):
		return signerpb.Algorithm_ALGORITHM_LICENSED_1
	case crypto.Algorithm("ML-DSA-65"):
		return signerpb.Algorithm_ALGORITHM_LICENSED_2
	case crypto.Algorithm("ML-DSA-87"):
		return signerpb.Algorithm_ALGORITHM_LICENSED_3
	case crypto.Algorithm("SLH-DSA-SHA2-128s"):
		return signerpb.Algorithm_ALGORITHM_LICENSED_4
	case crypto.Algorithm("SLH-DSA-SHA2-128f"):
		return signerpb.Algorithm_ALGORITHM_LICENSED_5
	case crypto.Algorithm("SLH-DSA-SHA2-192s"):
		return signerpb.Algorithm_ALGORITHM_LICENSED_6
	case crypto.Algorithm("SLH-DSA-SHA2-256s"):
		return signerpb.Algorithm_ALGORITHM_LICENSED_7
	default:
		return signerpb.Algorithm_ALGORITHM_UNSPECIFIED
	}
}

// hashFromProto maps a protocol hash to a crypto hash and its expected digest
// length in bytes.
func hashFromProto(h signerpb.Hash) (crypto.Hash, int, error) {
	switch h {
	case signerpb.Hash_HASH_SHA256:
		return crypto.SHA256, 32, nil
	case signerpb.Hash_HASH_SHA384:
		return crypto.SHA384, 48, nil
	case signerpb.Hash_HASH_SHA512:
		return crypto.SHA512, 64, nil
	case signerpb.Hash_HASH_NONE:
		// The message itself is signed; its length is bounded separately.
		return crypto.HashNone, 0, nil
	default:
		return "", 0, status.Errorf(codes.InvalidArgument, "unsupported hash %v", h)
	}
}

func paddingFromProto(p signerpb.RSAPadding) crypto.RSAPadding {
	if p == signerpb.RSAPadding_RSA_PADDING_PSS {
		return crypto.RSAPSS
	}
	return crypto.RSAPKCS1v15
}

func hashToProto(h crypto.Hash) signerpb.Hash {
	switch h {
	case crypto.SHA384:
		return signerpb.Hash_HASH_SHA384
	case crypto.SHA512:
		return signerpb.Hash_HASH_SHA512
	case crypto.HashNone:
		return signerpb.Hash_HASH_NONE
	default: // crypto.SHA256 and the empty default
		return signerpb.Hash_HASH_SHA256
	}
}

func paddingToProto(p crypto.RSAPadding) signerpb.RSAPadding {
	if p == crypto.RSAPSS {
		return signerpb.RSAPadding_RSA_PADDING_PSS
	}
	return signerpb.RSAPadding_RSA_PADDING_PKCS1V15
}

func artifactSignRequestFromProto(req *signerpb.SignArtifactRequest) (ArtifactSignRequest, error) {
	if req == nil {
		return ArtifactSignRequest{}, status.Error(codes.InvalidArgument, "nil artifact sign request")
	}
	if req.GetKind() == "" {
		return ArtifactSignRequest{}, status.Error(codes.InvalidArgument, "missing artifact kind")
	}
	if req.GetTenantId() == "" {
		return ArtifactSignRequest{}, status.Error(codes.InvalidArgument, "missing tenant id")
	}
	if req.GetAuthorityId() == "" {
		return ArtifactSignRequest{}, status.Error(codes.InvalidArgument, "missing authority id")
	}
	if len(req.GetPayload()) == 0 {
		return ArtifactSignRequest{}, status.Error(codes.InvalidArgument, "missing artifact payload")
	}
	payload := append([]byte(nil), req.GetPayload()...)
	return ArtifactSignRequest{
		Kind:        req.GetKind(),
		TenantID:    req.GetTenantId(),
		AuthorityID: req.GetAuthorityId(),
		KeyID:       req.GetKeyId(),
		Payload:     payload,
	}, nil
}

func artifactSignatureToProto(res ArtifactSignature) (*signerpb.SignArtifactResponse, error) {
	if res.KeyID == "" {
		return nil, status.Error(codes.Internal, "artifact signer returned empty key id")
	}
	if len(res.PublicKeyDER) == 0 {
		return nil, status.Error(codes.Internal, "artifact signer returned empty public key")
	}
	if len(res.Signature) == 0 {
		return nil, status.Error(codes.Internal, "artifact signer returned empty signature")
	}
	alg := algorithmToProto(res.Algorithm)
	if alg == signerpb.Algorithm_ALGORITHM_UNSPECIFIED {
		return nil, status.Error(codes.Internal, "artifact signer returned unsupported algorithm")
	}
	return &signerpb.SignArtifactResponse{
		KeyId:     res.KeyID,
		Algorithm: alg,
		PublicKey: append([]byte(nil), res.PublicKeyDER...),
		Signature: append([]byte(nil), res.Signature...),
	}, nil
}

func artifactSignRequestToProto(req ArtifactSignRequest) *signerpb.SignArtifactRequest {
	return &signerpb.SignArtifactRequest{
		Kind:        req.Kind,
		TenantId:    req.TenantID,
		AuthorityId: req.AuthorityID,
		KeyId:       req.KeyID,
		Payload:     append([]byte(nil), req.Payload...),
	}
}

func artifactSignatureFromProto(resp *signerpb.SignArtifactResponse) (ArtifactSignature, error) {
	if resp == nil {
		return ArtifactSignature{}, status.Error(codes.InvalidArgument, "nil artifact sign response")
	}
	alg, err := algorithmFromProto(resp.GetAlgorithm())
	if err != nil {
		return ArtifactSignature{}, err
	}
	return ArtifactSignature{
		KeyID:        resp.GetKeyId(),
		Algorithm:    alg,
		PublicKeyDER: append([]byte(nil), resp.GetPublicKey()...),
		Signature:    append([]byte(nil), resp.GetSignature()...),
	}, nil
}

func operationRequestFromProto(req *signerpb.OperationRequest) (OperationRequest, error) {
	if req == nil {
		return OperationRequest{}, status.Error(codes.InvalidArgument, "nil operation request")
	}
	if req.GetTenantId() == "" {
		return OperationRequest{}, status.Error(codes.InvalidArgument, "missing tenant id")
	}
	if req.GetOperation() == "" {
		return OperationRequest{}, status.Error(codes.InvalidArgument, "missing operation")
	}
	if len(req.GetPreconditions()) == 0 {
		return OperationRequest{}, status.Error(codes.InvalidArgument, "missing operation preconditions")
	}
	return OperationRequest{
		TenantID:       req.GetTenantId(),
		Operation:      req.GetOperation(),
		SubjectRef:     req.GetSubjectRef(),
		IdempotencyKey: req.GetIdempotencyKey(),
		Preconditions:  append([]byte(nil), req.GetPreconditions()...),
		Evidence:       append([]byte(nil), req.GetEvidence()...),
		Context:        append([]byte(nil), req.GetContext()...),
	}, nil
}

func operationDecisionToProto(dec OperationDecision) *signerpb.OperationResponse {
	return &signerpb.OperationResponse{
		Approved:      dec.Approved,
		RefusalRecord: append([]byte(nil), dec.RefusalRecord...),
		Authorization: append([]byte(nil), dec.Authorization...),
		Evidence:      append([]byte(nil), dec.Evidence...),
	}
}

func operationRequestToProto(req OperationRequest) *signerpb.OperationRequest {
	return &signerpb.OperationRequest{
		TenantId:       req.TenantID,
		Operation:      req.Operation,
		SubjectRef:     req.SubjectRef,
		IdempotencyKey: req.IdempotencyKey,
		Preconditions:  append([]byte(nil), req.Preconditions...),
		Evidence:       append([]byte(nil), req.Evidence...),
		Context:        append([]byte(nil), req.Context...),
	}
}

func operationDecisionFromProto(resp *signerpb.OperationResponse) OperationDecision {
	if resp == nil {
		return OperationDecision{}
	}
	return OperationDecision{
		Approved:      resp.GetApproved(),
		RefusalRecord: append([]byte(nil), resp.GetRefusalRecord()...),
		Authorization: append([]byte(nil), resp.GetAuthorization()...),
		Evidence:      append([]byte(nil), resp.GetEvidence()...),
	}
}

func gatedDestroyRequestFromProto(req *signerpb.GatedDestroyRequest) (GatedDestroyRequest, error) {
	if req == nil {
		return GatedDestroyRequest{}, status.Error(codes.InvalidArgument, "nil gated destroy request")
	}
	if req.GetTenantId() == "" {
		return GatedDestroyRequest{}, status.Error(codes.InvalidArgument, "missing tenant id")
	}
	if req.GetHandle() == nil || req.GetHandle().GetId() == "" {
		return GatedDestroyRequest{}, status.Error(codes.InvalidArgument, "missing key handle")
	}
	if err := refuseReservedAttestationHandle(req.GetHandle().GetId()); err != nil {
		return GatedDestroyRequest{}, err
	}
	if req.GetSubjectRef() == "" {
		return GatedDestroyRequest{}, status.Error(codes.InvalidArgument, "missing subject ref")
	}
	// Exactly one position frame: the deployment ledger position (legacy) or
	// the per-tenant ordinal. A request naming neither, or both, is refused; an
	// older signer that does not know field 14 therefore refuses a tenant-ordinal
	// request instead of running it.
	if req.GetLedgerPosition() == 0 && req.GetTenantPosition() == 0 {
		return GatedDestroyRequest{}, status.Error(codes.InvalidArgument, "missing ledger position")
	}
	if req.GetLedgerPosition() != 0 && req.GetTenantPosition() != 0 {
		return GatedDestroyRequest{}, status.Error(codes.InvalidArgument, "ledger position and tenant position are mutually exclusive")
	}
	return GatedDestroyRequest{
		TenantID:             req.GetTenantId(),
		Handle:               req.GetHandle().GetId(),
		SubjectRef:           req.GetSubjectRef(),
		AssertedFinalEpoch:   req.GetAssertedFinalEpoch(),
		LedgerPosition:       req.GetLedgerPosition(),
		TenantPosition:       req.GetTenantPosition(),
		RequiredSet:          append([]byte(nil), req.GetRequiredSet()...),
		RequiredSetDigest:    append([]byte(nil), req.GetRequiredSetDigest()...),
		SatisfiedSet:         append([]byte(nil), req.GetSatisfiedSet()...),
		SatisfactionEvidence: append([]byte(nil), req.GetSatisfactionEvidence()...),
		Authorization:        append([]byte(nil), req.GetAuthorization()...),
		Approvals:            append([]byte(nil), req.GetApprovals()...),
		AuditChainHead:       append([]byte(nil), req.GetAuditChainHead()...),
		Context:              append([]byte(nil), req.GetContext()...),
	}, nil
}

func gatedDestroyDecisionToProto(dec GatedDestroyDecision) *signerpb.GatedDestroyResponse {
	return &signerpb.GatedDestroyResponse{
		Approved:      dec.Approved,
		RefusalRecord: append([]byte(nil), dec.RefusalRecord...),
		Authorization: append([]byte(nil), dec.Authorization...),
		Evidence:      append([]byte(nil), dec.Evidence...),
	}
}

func gatedDestroyRequestToProto(req GatedDestroyRequest) *signerpb.GatedDestroyRequest {
	return &signerpb.GatedDestroyRequest{
		TenantId:             req.TenantID,
		Handle:               &signerpb.KeyHandle{Id: req.Handle},
		SubjectRef:           req.SubjectRef,
		AssertedFinalEpoch:   req.AssertedFinalEpoch,
		LedgerPosition:       req.LedgerPosition,
		TenantPosition:       req.TenantPosition,
		RequiredSet:          append([]byte(nil), req.RequiredSet...),
		RequiredSetDigest:    append([]byte(nil), req.RequiredSetDigest...),
		SatisfiedSet:         append([]byte(nil), req.SatisfiedSet...),
		SatisfactionEvidence: append([]byte(nil), req.SatisfactionEvidence...),
		Authorization:        append([]byte(nil), req.Authorization...),
		Approvals:            append([]byte(nil), req.Approvals...),
		AuditChainHead:       append([]byte(nil), req.AuditChainHead...),
		Context:              append([]byte(nil), req.Context...),
	}
}

func gatedDestroyDecisionFromProto(resp *signerpb.GatedDestroyResponse) GatedDestroyDecision {
	if resp == nil {
		return GatedDestroyDecision{}
	}
	return GatedDestroyDecision{
		Approved:      resp.GetApproved(),
		RefusalRecord: append([]byte(nil), resp.GetRefusalRecord()...),
		Authorization: append([]byte(nil), resp.GetAuthorization()...),
		Evidence:      append([]byte(nil), resp.GetEvidence()...),
	}
}

// mintRequestFromProto decodes a wire MintSuccessorRequest into the in-signer
// MintRequest (INT-01). It never carries private key material — the predecessor is
// a handle only.
func mintRequestFromProto(req *signerpb.MintSuccessorRequest) (MintRequest, error) {
	if req == nil {
		return MintRequest{}, status.Error(codes.InvalidArgument, "nil mint request")
	}
	alg, err := algorithmFromProto(req.GetTargetAlgorithm())
	if err != nil {
		return MintRequest{}, err
	}
	return MintRequest{
		IdentityID:               req.GetIdentityId(),
		TenantID:                 req.GetTenantId(),
		DeploymentScope:          req.GetDeploymentScope(),
		PredecessorHandle:        req.GetPredecessorHandle(),
		AssertedPredecessorEpoch: req.GetAssertedPredecessorEpoch(),
		TargetAlgorithm:          alg,
		PolicyRef:                req.GetPolicyRef(),
		PolicyDecision:           req.GetPolicyDecision(),
		Authorization:            req.GetAuthorization(),
		BreakGlass:               req.GetBreakGlass(),
		Attestation:              req.GetAttestation(),
		DelegationScope:          req.GetDelegationScope(),
		NotBefore:                req.GetNotBefore(),
		NotAfter:                 req.GetNotAfter(),
	}, nil
}

// mintResultToProto encodes an in-signer MintResult for the wire (INT-01). Only
// public material crosses the boundary.
func mintResultToProto(res MintResult) *signerpb.MintSuccessorResponse {
	return &signerpb.MintSuccessorResponse{
		Epoch:              res.Epoch,
		SuccessorAlgorithm: algorithmToProto(res.SuccessorAlgorithm),
		SuccessorPublicKey: res.SuccessorPublicDER,
		EncodedRecord:      res.EncodedRecord,
	}
}

// mintRequestToProto encodes an in-signer MintRequest for the wire, used by the
// control-plane client (INT-01).
func mintRequestToProto(req MintRequest) *signerpb.MintSuccessorRequest {
	return &signerpb.MintSuccessorRequest{
		IdentityId:               req.IdentityID,
		TenantId:                 req.TenantID,
		DeploymentScope:          req.DeploymentScope,
		PredecessorHandle:        req.PredecessorHandle,
		AssertedPredecessorEpoch: req.AssertedPredecessorEpoch,
		TargetAlgorithm:          algorithmToProto(req.TargetAlgorithm),
		PolicyRef:                req.PolicyRef,
		PolicyDecision:           req.PolicyDecision,
		Authorization:            req.Authorization,
		BreakGlass:               req.BreakGlass,
		Attestation:              req.Attestation,
		DelegationScope:          req.DelegationScope,
		NotBefore:                req.NotBefore,
		NotAfter:                 req.NotAfter,
	}
}

// mintResultFromProto decodes a wire MintSuccessorResponse for the client (INT-01).
// The authoritative successor algorithm is also bound inside the encoded record, so
// an unknown enum here degrades to the empty algorithm rather than an error.
func mintResultFromProto(resp *signerpb.MintSuccessorResponse) MintResult {
	if resp == nil {
		return MintResult{}
	}
	alg, _ := algorithmFromProto(resp.GetSuccessorAlgorithm())
	return MintResult{
		Epoch:              resp.GetEpoch(),
		SuccessorAlgorithm: alg,
		SuccessorPublicDER: resp.GetSuccessorPublicKey(),
		EncodedRecord:      resp.GetEncodedRecord(),
	}
}

// validateSignRequest is the request-parser guard fuzzed by the protocol fuzz
// test. It must never panic on arbitrary input and must reject malformed
// requests with a structured error.
func validateSignRequest(req *signerpb.SignRequest) error {
	if req == nil || req.GetHandle() == nil || req.GetHandle().GetId() == "" {
		return status.Error(codes.InvalidArgument, "missing key handle")
	}
	if len(req.GetDigest()) == 0 {
		return status.Error(codes.InvalidArgument, "missing digest")
	}
	if len(req.GetOperationId()) > maxSignOperationIDLen {
		return status.Errorf(codes.InvalidArgument, "operation id too long: %d bytes", len(req.GetOperationId()))
	}
	_, wantLen, err := hashFromProto(req.GetHash())
	if err != nil {
		return err
	}
	if req.GetHash() == signerpb.Hash_HASH_NONE {
		if len(req.GetDigest()) > maxPureMessageLen {
			return status.Errorf(codes.InvalidArgument, "message too long for a pure signature: %d bytes", len(req.GetDigest()))
		}
		return nil
	}
	if len(req.GetDigest()) > maxDigestLen {
		return status.Errorf(codes.InvalidArgument, "digest too long: %d bytes", len(req.GetDigest()))
	}
	if len(req.GetDigest()) != wantLen {
		return status.Errorf(codes.InvalidArgument, "digest length %d does not match hash %v", len(req.GetDigest()), req.GetHash())
	}
	return nil
}

// gatedIssueRequestToProto encodes an in-signer IssuancePreconditions + the requested
// agent-key algorithm for the wire, used by the control-plane client (AGID-INT-WIRE). It
// carries NO private key material -- every body is opaque bytes. An empty algorithm maps to
// ALGORITHM_UNSPECIFIED (the signer's key op then picks its default).
func gatedIssueRequestToProto(req IssuancePreconditions, alg crypto.Algorithm) *signerpb.GatedIssueRequest {
	return &signerpb.GatedIssueRequest{
		TenantId:          req.TenantID,
		TrustAnchorRef:    req.TrustAnchorRef,
		NotBefore:         req.NotBefore,
		NotAfter:          req.NotAfter,
		Preconditions:     req.Preconditions,
		SubjectRepr:       req.SubjectRepr,
		Attestation:       req.Attestation,
		AttestationMethod: req.AttestationMethod,
		Algorithm:         algorithmToProto(alg),
	}
}

// issuanceDecisionFromProto decodes a wire GatedIssueResponse for the client
// (AGID-INT-WIRE). It carries only public material: the approval flag, the signed refusal
// on a refusal, and, on approval, the opaque binding material + the issued credential
// public DER + opaque encoded record. No private key is present to decode.
func issuanceDecisionFromProto(resp *signerpb.GatedIssueResponse) IssuanceDecision {
	if resp == nil {
		return IssuanceDecision{}
	}
	return IssuanceDecision{
		Approved:            resp.GetApproved(),
		RefusalRecord:       resp.GetRefusalRecord(),
		BindingMaterial:     resp.GetBindingMaterial(),
		CredentialPublicDER: resp.GetCredentialPublicDer(),
		EncodedRecord:       resp.GetEncodedRecord(),
	}
}
