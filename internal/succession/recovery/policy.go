// SPDX-License-Identifier: BUSL-1.1

package recovery

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
)

// Policy is the tenant and identity scoped recovery policy read from the
// serving store. It carries public verification material only.
type Policy struct {
	TrustRootDER []byte
	Threshold    int
	Roster       []Approver
}

var (
	ErrPolicyRootMismatch   = errors.New("recovery: request trust root does not match configured policy")
	ErrPolicyQuorumMismatch = errors.New("recovery: authorization quorum does not match configured policy")
	ErrPolicyRosterMismatch = errors.New("recovery: authorization roster does not match configured policy")
)

// ValidatePolicy rejects an unusable or ambiguous m-of-n before it can become
// authority. Distinct IDs alone are insufficient: two IDs sharing a key would
// allow one custodian to satisfy both signatures.
func ValidatePolicy(policy Policy) error {
	if err := crypto.ValidatePublicKeyDER(policy.TrustRootDER); err != nil {
		return fmt.Errorf("recovery: trust root must be a usable public key: %w", err)
	}
	if policy.Threshold < 1 || len(policy.Roster) == 0 || policy.Threshold > len(policy.Roster) {
		return fmt.Errorf("%w: threshold must fit a nonempty roster", ErrThreshold)
	}
	ids := make(map[string]struct{}, len(policy.Roster))
	keys := make(map[string]struct{}, len(policy.Roster))
	for _, member := range policy.Roster {
		if strings.TrimSpace(member.ID) == "" || strings.TrimSpace(member.ID) != member.ID {
			return errors.New("recovery: each approver needs a canonical nonempty ID")
		}
		if _, duplicate := ids[member.ID]; duplicate {
			return errors.New("recovery: approver IDs must be distinct")
		}
		ids[member.ID] = struct{}{}
		if err := crypto.ValidatePublicKeyDER(member.PubDER); err != nil {
			return fmt.Errorf("recovery: approver %q needs a usable public key: %w", member.ID, err)
		}
		if _, duplicate := keys[string(member.PubDER)]; duplicate {
			return errors.New("recovery: approver public keys must be distinct")
		}
		keys[string(member.PubDER)] = struct{}{}
	}
	return nil
}

// VerifyConfiguredPolicy binds an authorization to the exact policy at the
// time of use. Both API admission and worker delivery call this function. A
// policy changed after enqueue therefore invalidates the old outbox request.
func VerifyConfiguredPolicy(policy Policy, requestRootDER []byte, auth RecoveryAuthorization, expected Expected, deploymentScope string) error {
	if err := ValidatePolicy(policy); err != nil {
		return err
	}
	if !bytes.Equal(requestRootDER, policy.TrustRootDER) {
		return ErrPolicyRootMismatch
	}
	if auth.Threshold != policy.Threshold {
		return ErrPolicyQuorumMismatch
	}
	if len(auth.Roster) != len(policy.Roster) {
		return ErrPolicyRosterMismatch
	}
	for i, member := range policy.Roster {
		if auth.Roster[i].ID != member.ID || !bytes.Equal(auth.Roster[i].PubDER, member.PubDER) {
			return ErrPolicyRosterMismatch
		}
	}
	if auth.Statement.DeploymentScope != deploymentScope {
		return ErrStatementMismatch
	}
	return VerifyAuthorization(auth, policy.TrustRootDER, expected)
}

// replacementDomain separates a policy replacement from every other message
// the trust root signs.
const replacementDomain = "trstctl/pcas/recovery/policy-replacement/v1"

// ErrReplacementUnauthorized means a policy replacement does not carry the
// current trust root's signature over this exact change.
var ErrReplacementUnauthorized = errors.New("recovery: policy replacement is not signed by the current trust root")

// encodeReplacement binds one identity's change from its current policy to the
// next one. Naming the current policy stops an old replacement from being
// replayed later to roll a newer policy back.
func encodeReplacement(identityID string, current, next Policy) []byte {
	var b bytes.Buffer
	writeField(&b, []byte(replacementDomain))
	writeField(&b, []byte(identityID))
	for _, policy := range []Policy{current, next} {
		writeField(&b, policy.TrustRootDER)
		writeField(&b, encodeRoster(policy.Threshold, policy.Roster))
	}
	return b.Bytes()
}

// SamePolicy reports whether two policies name the same trust root, threshold
// and ordered roster.
func SamePolicy(a, b Policy) bool {
	return bytes.Equal(a.TrustRootDER, b.TrustRootDER) &&
		bytes.Equal(encodeRoster(a.Threshold, a.Roster), encodeRoster(b.Threshold, b.Roster))
}

// SignPolicyReplacement produces the current trust root's signature that
// authorizes replacing an identity's recovery policy. Offline ceremony tooling
// calls it; the control plane never holds the root key.
func SignPolicyReplacement(currentRoot crypto.Signer, identityID string, current, next Policy) ([]byte, error) {
	return currentRoot.Sign(encodeReplacement(identityID, current, next), crypto.SignOptions{Hash: crypto.SHA256})
}

// VerifyPolicyReplacement checks that the current policy's trust root signed
// the change to next. Without it a caller able to write policies could install
// its own quorum and authorize a recovery by itself (C0185).
func VerifyPolicyReplacement(identityID string, current, next Policy, signature []byte) error {
	if len(signature) == 0 {
		return ErrReplacementUnauthorized
	}
	if err := crypto.VerifyMessage(current.TrustRootDER, encodeReplacement(identityID, current, next), signature); err != nil {
		return fmt.Errorf("%w: %v", ErrReplacementUnauthorized, err)
	}
	return nil
}
