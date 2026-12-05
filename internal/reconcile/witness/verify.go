// SPDX-License-Identifier: BUSL-1.1

package witness

import (
	"bytes"
	"fmt"
	"slices"
	"sort"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/reconcile/digest"
)

type OfflineVerifyRequest struct {
	Evidence               Evidence
	Digests                []digest.SignedDigest
	TrustedDigestKeys      map[string]crypto.PublicKey
	TrustedWitnessKeys     map[string]crypto.PublicKey
	VerifierAuthority      string
	RequireCountersignFrom string
	// WitnessAuthorityKeys maps an authority to the witness key IDs the
	// verifier's own trust policy assigns it. A required countersignature
	// counts only under this mapping (CountersignedBy).
	WitnessAuthorityKeys map[string][]string
}

func VerifyOffline(req OfflineVerifyRequest) error {
	if err := req.Evidence.validateShape(); err != nil {
		return err
	}
	bodyPayload, err := req.Evidence.Body.CanonicalBytes()
	if err != nil {
		return err
	}
	digests, err := verifyDigestRefs(req.Evidence.Body, req.Digests, req.TrustedDigestKeys)
	if err != nil {
		return err
	}
	if req.VerifierAuthority != "" {
		if _, ok := digests[req.VerifierAuthority]; !ok {
			return fmt.Errorf("%w: verifier authority missing digest", ErrInvalidWitness)
		}
	}
	if err := verifyWitnessSignatures(bodyPayload, req.Evidence.Signatures, req.TrustedWitnessKeys); err != nil {
		return err
	}
	if err := verifyWitnessSignatures(bodyPayload, req.Evidence.CounterSignatures, req.TrustedWitnessKeys); err != nil {
		return err
	}
	if req.RequireCountersignFrom != "" && !CountersignedBy(req.Evidence, req.RequireCountersignFrom, req.WitnessAuthorityKeys) {
		return fmt.Errorf("%w: missing required countersignature", ErrInvalidWitness)
	}
	for _, dispute := range req.Evidence.Disputes {
		if err := dispute.Verify(req.TrustedWitnessKeys); err != nil {
			return err
		}
	}
	for _, entry := range req.Evidence.Body.Entries {
		if err := verifyEntry(entry, digests); err != nil {
			return err
		}
	}
	return nil
}

func verifyDigestRefs(body Body, signed []digest.SignedDigest, trusted map[string]crypto.PublicKey) (map[string]digest.SignedDigest, error) {
	byAuthority := map[string]digest.SignedDigest{}
	for _, sd := range signed {
		if err := sd.Verify(trusted); err != nil {
			return nil, err
		}
		byAuthority[sd.Body.AuthorityID] = sd
	}
	for _, ref := range body.DigestRefs {
		sd, ok := byAuthority[ref.AuthorityID]
		if !ok {
			return nil, fmt.Errorf("%w: missing signed digest for %s", ErrInvalidWitness, ref.AuthorityID)
		}
		if !bytes.Equal(sd.DigestHash, ref.DigestHash) || sd.KeyID != ref.KeyID || sd.Algorithm != ref.Algorithm ||
			!bytes.Equal(sd.PublicKeyDER, ref.PublicKeyDER) || !bytes.Equal(sd.Signature, ref.Signature) {
			return nil, fmt.Errorf("%w: digest ref mismatch for %s", ErrInvalidWitness, ref.AuthorityID)
		}
	}
	// N0050: only digests the body references count; an unrelated trusted
	// digest cannot satisfy an authority check.
	referenced := make(map[string]digest.SignedDigest, len(body.DigestRefs))
	for _, ref := range body.DigestRefs {
		referenced[ref.AuthorityID] = byAuthority[ref.AuthorityID]
	}
	return referenced, nil
}

func verifyWitnessSignatures(payload []byte, sigs []WitnessSignature, trusted map[string]crypto.PublicKey) error {
	for _, sig := range sigs {
		if err := sig.VerifyPayload(payload, trusted); err != nil {
			return err
		}
	}
	return nil
}

// CountersignedBy reports whether evidence carries a countersignature that
// counts for authorityID. The authority label on a signature is not covered by
// the signature (N0055), so the label alone proves nothing: a countersignature
// counts only when its key is one authorityKeys assigns to authorityID and no
// primary signature was made with that key. With no key assigned to the
// authority nothing counts. Callers verify the signatures themselves first.
func CountersignedBy(evidence Evidence, authorityID string, authorityKeys map[string][]string) bool {
	allowed := authorityKeys[authorityID]
	if authorityID == "" || len(allowed) == 0 {
		return false
	}
	primary := make(map[string]bool, len(evidence.Signatures))
	for _, sig := range evidence.Signatures {
		primary[sig.KeyID] = true
	}
	for _, sig := range evidence.CounterSignatures {
		if sig.AuthorityID == authorityID && !primary[sig.KeyID] && slices.Contains(allowed, sig.KeyID) {
			return true
		}
	}
	return false
}

func verifyEntry(entry Entry, digests map[string]digest.SignedDigest) error {
	switch entry.Class {
	case ClassPresence:
		if entry.PresentAuthority == "" || entry.Absence == nil {
			return ErrInvalidWitness
		}
		keyBytes, err := digest.RecordKeyBytes(entry.RecordKey)
		if err != nil {
			return fmt.Errorf("%w: presence entry record key: %v", ErrInvalidWitness, err)
		}
		// N0236: exactly one inclusion, from the present authority, for the
		// entry's own record.
		if len(entry.Inclusions) != 1 || entry.Inclusions[0].AuthorityID != entry.PresentAuthority {
			return fmt.Errorf("%w: presence entry needs exactly one inclusion proof from %s", ErrInvalidWitness, entry.PresentAuthority)
		}
		if err := verifyInclusionRef(entry.Inclusions[0], digests); err != nil {
			return err
		}
		if !bytes.Equal(entry.Inclusions[0].Proof.RecordKeyBytes, keyBytes) {
			return fmt.Errorf("%w: inclusion proof does not name the entry's record", ErrInvalidWitness)
		}
		absentAuthority, ok := otherAuthority(digests, entry.PresentAuthority)
		if !ok {
			return fmt.Errorf("%w: no absent authority for presence proof", ErrInvalidWitness)
		}
		if !bytes.Equal(keyBytes, entry.Absence.TargetKeyBytes) {
			return fmt.Errorf("%w: absence proof does not name the entry's record", ErrInvalidWitness)
		}
		absent := digests[absentAuthority].Body
		if !entry.Absence.Verify(absent.MerkleRoot, absent.RecordCount) {
			return fmt.Errorf("%w: absence proof failed", ErrInvalidWitness)
		}
		return verifyDisclosed(entry)
	case ClassAttributeConflict:
		keyBytes, err := digest.RecordKeyBytes(entry.RecordKey)
		if err != nil {
			return fmt.Errorf("%w: attribute entry record key: %v", ErrInvalidWitness, err)
		}
		if len(entry.Inclusions) != 2 || entry.Inclusions[0].AuthorityID == entry.Inclusions[1].AuthorityID {
			return fmt.Errorf("%w: attribute conflict needs one inclusion from each of two authorities", ErrInvalidWitness)
		}
		for _, inc := range entry.Inclusions {
			if err := verifyInclusionRef(inc, digests); err != nil {
				return err
			}
			if !bytes.Equal(inc.Proof.RecordKeyBytes, keyBytes) {
				return fmt.Errorf("%w: inclusion proof does not name the entry's record", ErrInvalidWitness)
			}
		}
		if bytes.Equal(entry.Inclusions[0].Proof.CanonicalRecordBytes, entry.Inclusions[1].Proof.CanonicalRecordBytes) {
			return fmt.Errorf("%w: attribute conflict records do not differ", ErrInvalidWitness)
		}
		return verifyDisclosed(entry)
	case ClassPolicyViolation:
		keyBytes, err := digest.RecordKeyBytes(entry.RecordKey)
		if err != nil {
			return fmt.Errorf("%w: policy entry record key: %v", ErrInvalidWitness, err)
		}
		if len(entry.Inclusions) != 1 || entry.Policy == nil {
			return ErrInvalidWitness
		}
		inc := entry.Inclusions[0]
		if err := verifyInclusionRef(inc, digests); err != nil {
			return err
		}
		if !bytes.Equal(inc.Proof.RecordKeyBytes, keyBytes) ||
			entry.Policy.AuthorityID != inc.AuthorityID || entry.Policy.RecordKey != entry.RecordKey {
			return fmt.Errorf("%w: policy evidence does not match its inclusion proof", ErrInvalidWitness)
		}
		return verifyDisclosed(entry)
	case ClassStaleness:
		if entry.Staleness == nil {
			return ErrInvalidWitness
		}
	default:
		return fmt.Errorf("%w: unknown class %q", ErrInvalidWitness, entry.Class)
	}
	return nil
}

// verifyDisclosed requires every disclosed record to be the exact record an
// already verified inclusion proof of the same authority commits to (N0236).
func verifyDisclosed(entry Entry) error {
	for _, rec := range entry.DisclosedRecords {
		keyBytes, err := digest.RecordKeyBytes(rec.RecordKey)
		if err != nil {
			return fmt.Errorf("%w: disclosed record key: %v", ErrInvalidWitness, err)
		}
		proven := false
		for _, inc := range entry.Inclusions {
			if inc.AuthorityID == rec.AuthorityID && bytes.Equal(inc.Proof.RecordKeyBytes, keyBytes) &&
				bytes.Equal(inc.Proof.CanonicalRecordBytes, rec.CanonicalRecordBytes) {
				proven = true
				break
			}
		}
		if !proven {
			return fmt.Errorf("%w: disclosed record is not the record its inclusion proof commits to", ErrInvalidWitness)
		}
	}
	return nil
}

func verifyInclusionRef(ref InclusionProofRef, digests map[string]digest.SignedDigest) error {
	sd, ok := digests[ref.AuthorityID]
	if !ok {
		return fmt.Errorf("%w: missing digest for inclusion authority %s", ErrInvalidWitness, ref.AuthorityID)
	}
	if !ref.Proof.Verify(sd.Body.MerkleRoot) {
		return fmt.Errorf("%w: inclusion proof failed for %s", ErrInvalidWitness, ref.AuthorityID)
	}
	return nil
}

func otherAuthority(digests map[string]digest.SignedDigest, present string) (string, bool) {
	// Deterministic: the lexically first other authority, never map order.
	var others []string
	for authorityID := range digests {
		if authorityID != present {
			others = append(others, authorityID)
		}
	}
	if len(others) == 0 {
		return "", false
	}
	sort.Strings(others)
	return others[0], true
}
