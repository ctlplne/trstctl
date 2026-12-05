// SPDX-License-Identifier: BUSL-1.1

package gate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	bgquorum "trstctl.com/trstctl/internal/breakglass/quorum"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
)

const (
	quorumEvidenceDomain = "trstctl/vdec/gated-destruction/quorum-evidence/v1"
	quorumPolicyFile     = "vdec-gated-destruction-quorum.json"
	// ApprovalStatementDomain names the statement each operator signs to
	// approve one gated destruction (N0029).
	ApprovalStatementDomain = "trstctl/vdec/gated-destruction/approval/v1"
)

var ErrQuorumNotMet = errors.New("vdec gate: quorum not met")

type DestroyContextV1 struct {
	Version  int    `json:"version"`
	KeyClass string `json:"key_class,omitempty"`
}

type QuorumApprovalsV1 struct {
	Version   int      `json:"version"`
	KeyClass  string   `json:"key_class"`
	Approvals []string `json:"approvals"`
	// Signatures are the operators' signatures over their approval
	// statements. Under a policy with operator keys only these count; the
	// names in Approvals are not evidence (N0029).
	Signatures []QuorumApprovalSignatureV1 `json:"signatures,omitempty"`
}

// QuorumApprovalSignatureV1 is one operator's signature over
// ApprovalStatement for the destruction it approves, valid until NotAfter
// (Unix seconds).
type QuorumApprovalSignatureV1 struct {
	Operator  string `json:"operator"`
	NotAfter  int64  `json:"not_after"`
	Signature []byte `json:"signature"`
}

// ApprovalSubject is the destruction an approval names: one tenant's key at
// one final epoch.
type ApprovalSubject struct {
	TenantID    string
	StableKeyID string
	FinalEpoch  uint64
}

// ApprovalStatement is the exact bytes an operator signs to approve the
// destruction of subject's key of keyClass. It names the tenant, the key, the
// final epoch, the key class, the operator and the approval's expiry, so a
// signature approves that destruction only.
func ApprovalStatement(subject ApprovalSubject, keyClass, operator string, notAfter int64) ([]byte, error) {
	subject.TenantID = strings.TrimSpace(subject.TenantID)
	subject.StableKeyID = strings.TrimSpace(subject.StableKeyID)
	keyClass = strings.TrimSpace(keyClass)
	operator = strings.TrimSpace(operator)
	if subject.TenantID == "" || subject.StableKeyID == "" || subject.FinalEpoch == 0 || keyClass == "" || operator == "" || notAfter <= 0 {
		return nil, fmt.Errorf("%w: approval statement needs tenant, key, final epoch, key class, operator and expiry", ErrInvalidEvidence)
	}
	return json.Marshal(struct {
		Domain      string `json:"domain"`
		TenantID    string `json:"tenant_id"`
		StableKeyID string `json:"stable_key_id"`
		FinalEpoch  uint64 `json:"final_epoch"`
		KeyClass    string `json:"key_class"`
		Operator    string `json:"operator"`
		NotAfter    int64  `json:"not_after"`
	}{ApprovalStatementDomain, subject.TenantID, subject.StableKeyID, subject.FinalEpoch, keyClass, operator, notAfter})
}

// QuorumEvidence carries the VDEC-claim-11 quorum: approvals from a threshold of
// distinct operators, bound into the destruction-record commitment.
type QuorumEvidence struct {
	Version           int      `json:"version"`
	Domain            string   `json:"domain"`
	KeyClass          string   `json:"key_class"`
	Threshold         int      `json:"threshold"`
	AuthorizedCount   int      `json:"authorized_count"`
	ApprovalCount     int      `json:"approval_count"`
	Approvers         []string `json:"approvers,omitempty"`
	ApproversRedacted bool     `json:"approvers_redacted,omitempty"`
	ApproverDigest    []byte   `json:"approver_digest"`
	Satisfied         bool     `json:"satisfied"`
	// ApprovalsUnsigned records that the policy accepted operator names
	// without per-operator signatures, so the record does not overstate who
	// proved approval (N0029).
	ApprovalsUnsigned bool `json:"approvals_unsigned,omitempty"`
}

// QuorumRequirement is one key class's m-of-n requirement. OperatorKeys holds
// each operator's public key; an approval counts only as that operator's
// signature over the destruction's approval statement. UnsignedApprovals is
// the explicit opt-out that accepts names alone and is recorded in the
// evidence.
type QuorumRequirement struct {
	bgquorum.Quorum
	OperatorKeys      map[string]crypto.PublicKey
	UnsignedApprovals bool
}

type QuorumPolicy map[string]QuorumRequirement

type QuorumPolicyV1 struct {
	Version      int                   `json:"version"`
	Requirements []QuorumRequirementV1 `json:"requirements"`
}

type QuorumRequirementV1 struct {
	KeyClass  string   `json:"key_class"`
	Threshold int      `json:"threshold"`
	Operators []string `json:"operators"`
	// OperatorKeys maps each operator to a PEM public key. Required for every
	// operator unless UnsignedApprovals is set.
	OperatorKeys      map[string]string `json:"operator_keys,omitempty"`
	UnsignedApprovals bool              `json:"unsigned_approvals,omitempty"`
}

func EncodeDestroyContext(keyClass string) ([]byte, error) {
	body := DestroyContextV1{Version: SchemaV1, KeyClass: strings.TrimSpace(keyClass)}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("vdec gate: encode destroy context: %w", err)
	}
	return raw, nil
}

func DecodeDestroyContext(raw []byte) (DestroyContextV1, error) {
	if len(raw) == 0 {
		return DestroyContextV1{}, nil
	}
	var body DestroyContextV1
	if err := json.Unmarshal(raw, &body); err != nil {
		return DestroyContextV1{}, fmt.Errorf("%w: decode destroy context: %v", ErrInvalidEvidence, err)
	}
	if body.Version != 0 && body.Version != SchemaV1 {
		return DestroyContextV1{}, fmt.Errorf("%w: unsupported destroy context version %d", ErrInvalidEvidence, body.Version)
	}
	body.Version = SchemaV1
	body.KeyClass = strings.TrimSpace(body.KeyClass)
	return body, nil
}

func EncodeQuorumApprovals(keyClass string, approvals []string, signatures ...QuorumApprovalSignatureV1) ([]byte, error) {
	body := QuorumApprovalsV1{
		Version:    SchemaV1,
		KeyClass:   strings.TrimSpace(keyClass),
		Approvals:  cloneStrings(approvals),
		Signatures: cloneApprovalSignatures(signatures),
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("vdec gate: encode quorum approvals: %w", err)
	}
	return raw, nil
}

func DecodeQuorumEvidence(raw []byte) (QuorumEvidence, error) {
	if len(raw) == 0 {
		return QuorumEvidence{}, fmt.Errorf("%w: missing quorum evidence", ErrInvalidEvidence)
	}
	var ev QuorumEvidence
	if err := json.Unmarshal(raw, &ev); err != nil {
		return QuorumEvidence{}, fmt.Errorf("%w: decode quorum evidence: %v", ErrInvalidEvidence, err)
	}
	ev = NormalizeQuorumEvidence(ev)
	if err := ValidateQuorumEvidence(ev); err != nil {
		return QuorumEvidence{}, err
	}
	return ev, nil
}

func EncodeQuorumEvidence(ev QuorumEvidence) ([]byte, error) {
	ev = NormalizeQuorumEvidence(ev)
	if err := ValidateQuorumEvidence(ev); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return nil, fmt.Errorf("vdec gate: encode quorum evidence: %w", err)
	}
	return raw, nil
}

func NormalizeQuorumEvidence(ev QuorumEvidence) QuorumEvidence {
	ev.Version = SchemaV1
	ev.Domain = quorumEvidenceDomain
	ev.KeyClass = strings.TrimSpace(ev.KeyClass)
	if ev.ApproversRedacted {
		ev.Approvers = nil
	} else {
		ev.Approvers = distinctSortedStrings(ev.Approvers)
		ev.ApprovalCount = len(ev.Approvers)
		ev.ApproverDigest = quorumApproverDigest(ev.KeyClass, ev.Approvers)
	}
	ev.Satisfied = ev.Threshold > 0 && ev.ApprovalCount >= ev.Threshold
	return ev
}

func ValidateQuorumEvidence(ev QuorumEvidence) error {
	ev = NormalizeQuorumEvidence(ev)
	if ev.KeyClass == "" || ev.Threshold <= 0 || ev.AuthorizedCount < ev.Threshold {
		return fmt.Errorf("%w: key class, threshold, and authorized count are required", ErrInvalidEvidence)
	}
	if !ev.Satisfied {
		return fmt.Errorf("%w: only %d distinct approvals for threshold %d", ErrQuorumNotMet, ev.ApprovalCount, ev.Threshold)
	}
	if len(ev.ApproverDigest) != 32 {
		return fmt.Errorf("%w: approver digest is required", ErrInvalidEvidence)
	}
	return nil
}

// RedactQuorumEvidence preserves signer-verified threshold proof while removing
// operator identities before the immutable public destruction record is minted.
func RedactQuorumEvidence(ev QuorumEvidence) (QuorumEvidence, error) {
	ev = NormalizeQuorumEvidence(ev)
	if err := ValidateQuorumEvidence(ev); err != nil {
		return QuorumEvidence{}, err
	}
	ev.ApproversRedacted = true
	ev.Approvers = nil
	return NormalizeQuorumEvidence(ev), nil
}

func QuorumEvidenceDigest(ev QuorumEvidence) ([]byte, error) {
	raw, err := EncodeQuorumEvidence(ev)
	if err != nil {
		return nil, err
	}
	body := struct {
		Domain   string `json:"domain"`
		Evidence []byte `json:"evidence"`
	}{Domain: quorumEvidenceDomain, Evidence: raw}
	wrapped, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("vdec gate: encode quorum evidence digest: %w", err)
	}
	return crypto.SHA256Sum(wrapped), nil
}

func LoadQuorumPolicy(dir string) (QuorumPolicy, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, nil
	}
	// Through a directory handle: the quorum policy decides how many approvals a
	// decommission needs, so a symlink in dir must not redirect that read.
	root, err := os.OpenRoot(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("vdec gate: open quorum policy dir: %w", err)
	}
	defer func() { _ = root.Close() }()
	raw, err := root.ReadFile(quorumPolicyFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("vdec gate: read quorum policy: %w", err)
	}
	return DecodeQuorumPolicy(raw)
}

func DecodeQuorumPolicy(raw []byte) (QuorumPolicy, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var body QuorumPolicyV1
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, fmt.Errorf("%w: decode quorum policy: %v", ErrInvalidEvidence, err)
	}
	if body.Version != 0 && body.Version != SchemaV1 {
		return nil, fmt.Errorf("%w: unsupported quorum policy version %d", ErrInvalidEvidence, body.Version)
	}
	policy := make(QuorumPolicy, len(body.Requirements))
	for _, req := range body.Requirements {
		keyClass := strings.TrimSpace(req.KeyClass)
		quorum := bgquorum.Quorum{
			Threshold: req.Threshold,
			Operators: cloneStrings(req.Operators),
		}
		if keyClass == "" || quorum.Threshold <= 0 || len(quorum.Operators) < quorum.Threshold {
			return nil, fmt.Errorf("%w: quorum policy requires key class, threshold, and operators", ErrInvalidEvidence)
		}
		if err := quorum.Verify(quorum.Operators); err != nil {
			return nil, fmt.Errorf("%w: quorum policy for %s: %v", ErrInvalidEvidence, keyClass, err)
		}
		requirement := QuorumRequirement{Quorum: quorum, UnsignedApprovals: req.UnsignedApprovals}
		keys, err := decodeOperatorKeys(keyClass, quorum.Operators, req.OperatorKeys, req.UnsignedApprovals)
		if err != nil {
			return nil, err
		}
		requirement.OperatorKeys = keys
		policy[keyClass] = requirement
	}
	if len(policy) == 0 {
		return nil, nil
	}
	return policy, nil
}

// decodeOperatorKeys parses a requirement's operator keys: one per listed
// operator and none for anyone else, unless the requirement opts out of
// signatures, in which case it must list none.
func decodeOperatorKeys(keyClass string, operators []string, raw map[string]string, unsigned bool) (map[string]crypto.PublicKey, error) {
	if unsigned {
		if len(raw) != 0 {
			return nil, fmt.Errorf("%w: quorum policy for %s sets unsigned_approvals and lists operator keys", ErrInvalidEvidence, keyClass)
		}
		return nil, nil
	}
	listed := make(map[string]bool, len(operators))
	for _, op := range operators {
		listed[op] = true
	}
	keys := make(map[string]crypto.PublicKey, len(raw))
	for op, pemText := range raw {
		if !listed[op] {
			return nil, fmt.Errorf("%w: quorum policy for %s has a key for %q, who is not a listed operator", ErrInvalidEvidence, keyClass, op)
		}
		pub, err := crypto.ParsePublicKeyPEM([]byte(pemText))
		if err != nil {
			return nil, fmt.Errorf("%w: quorum policy for %s: operator %q key: %v", ErrInvalidEvidence, keyClass, op, err)
		}
		keys[op] = pub
	}
	for _, op := range operators {
		if _, ok := keys[op]; !ok {
			return nil, fmt.Errorf("%w: quorum policy for %s lists no key for operator %q; add operator_keys, or set unsigned_approvals to accept names without signatures", ErrInvalidEvidence, keyClass, op)
		}
	}
	return keys, nil
}

func (p QuorumPolicy) Requirement(keyClass string) (QuorumRequirement, bool) {
	if p == nil {
		return QuorumRequirement{}, false
	}
	q, ok := p[strings.TrimSpace(keyClass)]
	return q, ok
}

// VerifyApprovals checks raw approvals for the destruction of subject's key of
// keyClass at now. Under a requirement with operator keys, an approver counts
// only through a signature by that operator's key over ApprovalStatement for
// this exact subject that has not expired; names without a signature do not
// count.
func (p QuorumPolicy) VerifyApprovals(keyClass string, raw []byte, subject ApprovalSubject, now time.Time) (QuorumEvidence, error) {
	keyClass = strings.TrimSpace(keyClass)
	q, required := p.Requirement(keyClass)
	if !required {
		return QuorumEvidence{}, nil
	}
	if len(raw) == 0 {
		return QuorumEvidence{}, fmt.Errorf("%w: approvals are required for key class %s", ErrQuorumNotMet, keyClass)
	}
	var approvals QuorumApprovalsV1
	if err := json.Unmarshal(raw, &approvals); err != nil {
		return QuorumEvidence{}, fmt.Errorf("%w: decode quorum approvals: %v", ErrInvalidEvidence, err)
	}
	if approvals.Version != 0 && approvals.Version != SchemaV1 {
		return QuorumEvidence{}, fmt.Errorf("%w: unsupported quorum approval version %d", ErrInvalidEvidence, approvals.Version)
	}
	approvals.KeyClass = strings.TrimSpace(approvals.KeyClass)
	if approvals.KeyClass != keyClass {
		return QuorumEvidence{}, fmt.Errorf("%w: approval key class %q does not match destroy key class %q", ErrInvalidEvidence, approvals.KeyClass, keyClass)
	}
	approvers := approvals.Approvals
	if !q.UnsignedApprovals {
		verified, err := verifyApprovalSignatures(q, keyClass, approvals.Signatures, subject, now)
		if err != nil {
			return QuorumEvidence{}, err
		}
		approvers = verified
	}
	if err := q.Verify(approvers); err != nil {
		return QuorumEvidence{}, fmt.Errorf("%w: %v", ErrQuorumNotMet, err)
	}
	ev := NormalizeQuorumEvidence(QuorumEvidence{
		KeyClass:          keyClass,
		Threshold:         q.Threshold,
		AuthorizedCount:   len(q.Operators),
		Approvers:         approvers,
		ApprovalsUnsigned: q.UnsignedApprovals,
	})
	if err := ValidateQuorumEvidence(ev); err != nil {
		return QuorumEvidence{}, err
	}
	return ev, nil
}

func (p QuorumPolicy) VerifyEvidence(keyClass string, ev QuorumEvidence) error {
	keyClass = strings.TrimSpace(keyClass)
	q, required := p.Requirement(keyClass)
	if !required {
		return nil
	}
	ev = NormalizeQuorumEvidence(ev)
	if ev.KeyClass != keyClass {
		return fmt.Errorf("%w: quorum evidence key class %q does not match %q", ErrInvalidEvidence, ev.KeyClass, keyClass)
	}
	if ev.Threshold != q.Threshold || ev.AuthorizedCount != len(q.Operators) {
		return fmt.Errorf("%w: quorum threshold or authorization set changed", ErrInvalidEvidence)
	}
	if ev.ApprovalsUnsigned != q.UnsignedApprovals {
		return fmt.Errorf("%w: quorum evidence signature mode does not match the policy", ErrInvalidEvidence)
	}
	if err := q.Verify(ev.Approvers); err != nil {
		return fmt.Errorf("%w: %v", ErrQuorumNotMet, err)
	}
	return ValidateQuorumEvidence(ev)
}

func (g *Gate) verifyQuorum(req signing.GatedDestroyRequest) ([]byte, error) {
	ctx, err := DecodeDestroyContext(req.Context)
	if err != nil {
		return nil, err
	}
	if _, required := g.quorum.Requirement(ctx.KeyClass); !required {
		return nil, nil
	}
	ev, err := g.quorum.VerifyApprovals(ctx.KeyClass, req.Approvals, ApprovalSubject{
		TenantID: req.TenantID, StableKeyID: req.SubjectRef, FinalEpoch: req.AssertedFinalEpoch,
	}, g.now())
	if err != nil {
		return nil, err
	}
	raw, err := EncodeQuorumEvidence(ev)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func cloneQuorumPolicy(in QuorumPolicy) QuorumPolicy {
	if in == nil {
		return nil
	}
	out := make(QuorumPolicy, len(in))
	for key, q := range in {
		q.Operators = cloneStrings(q.Operators)
		if q.OperatorKeys != nil {
			keys := make(map[string]crypto.PublicKey, len(q.OperatorKeys))
			for op, pub := range q.OperatorKeys {
				pub.DER = append([]byte(nil), pub.DER...)
				keys[op] = pub
			}
			q.OperatorKeys = keys
		}
		out[strings.TrimSpace(key)] = q
	}
	return out
}

// verifyApprovalSignatures returns the distinct operators whose signatures
// verify under their policy keys over this subject's approval statement and
// have not expired. Any signature that does not verify refuses the request.
func verifyApprovalSignatures(q QuorumRequirement, keyClass string, signatures []QuorumApprovalSignatureV1, subject ApprovalSubject, now time.Time) ([]string, error) {
	var out []string
	for _, sig := range signatures {
		operator := strings.TrimSpace(sig.Operator)
		pub, ok := q.OperatorKeys[operator]
		if !ok {
			return nil, fmt.Errorf("%w: %q is not an operator with a key in the quorum policy", ErrQuorumNotMet, operator)
		}
		if sig.NotAfter < now.Unix() {
			return nil, fmt.Errorf("%w: approval by %q expired", ErrQuorumNotMet, operator)
		}
		statement, err := ApprovalStatement(subject, keyClass, operator, sig.NotAfter)
		if err != nil {
			return nil, err
		}
		if err := crypto.VerifyAlgorithmMessage(pub, statement, sig.Signature); err != nil {
			return nil, fmt.Errorf("%w: approval signature by %q does not verify", ErrQuorumNotMet, operator)
		}
		out = append(out, operator)
	}
	return out, nil
}

func cloneApprovalSignatures(in []QuorumApprovalSignatureV1) []QuorumApprovalSignatureV1 {
	if len(in) == 0 {
		return nil
	}
	out := make([]QuorumApprovalSignatureV1, len(in))
	for i, s := range in {
		out[i] = QuorumApprovalSignatureV1{Operator: strings.TrimSpace(s.Operator), NotAfter: s.NotAfter, Signature: append([]byte(nil), s.Signature...)}
	}
	return out
}

func quorumApproverDigest(keyClass string, approvers []string) []byte {
	body := struct {
		Domain    string   `json:"domain"`
		KeyClass  string   `json:"key_class"`
		Approvers []string `json:"approvers"`
	}{
		Domain:    quorumEvidenceDomain + "/approvers",
		KeyClass:  strings.TrimSpace(keyClass),
		Approvers: distinctSortedStrings(approvers),
	}
	raw, _ := json.Marshal(body)
	return crypto.SHA256Sum(raw)
}

func distinctSortedStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func cloneStrings(in []string) []string {
	if in == nil {
		return nil
	}
	return append([]string(nil), in...)
}
