// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
	"trstctl.com/trstctl/internal/succession"
)

// pcas_successor_attestation.go holds the signer's PCAS successor-key attestation
// key and the one RPC that signs with it (N0071). In workload-held succession the
// control plane builds the commitment, so a compromised control plane could name a
// successor key it holds itself. The signer therefore attests, with a key only it
// holds, that it generated and holds the successor key at the tenant-bound handle
// for an epoch; the workload agent checks that attestation against a key pinned
// from the signer host before it co-signs.
//
// The attestation key lives in the signer keystore at a reserved handle. No generic
// RPC may name that handle: not Sign, GenerateKey, GetPublicKey, RevokeKey,
// DestroyKey, GatedDestroy, ZeroizeKey, a KEM RPC, a key import, nor a successor
// mint or predecessor lookup. Otherwise the control plane could use the key to
// sign arbitrary bytes, or destroy it, or replace it.

var errReservedAttestationHandle = status.Error(codes.PermissionDenied, "signer key handle is reserved for the PCAS successor attestation key")

// reservedAttestationHandle reports whether handle names the attestation key,
// directly or through any alias. The keystore maps a handle to a file stem with
// sanitizeHandle, so every spelling that sanitizes to the same stem (and any case
// variant, for case-insensitive file systems) is the same key on disk.
func reservedAttestationHandle(handle string) bool {
	if handle == "" {
		return false
	}
	return strings.EqualFold(sanitizeHandle(handle), sanitizeHandle(succession.SuccessorAttestationHandle))
}

func refuseReservedAttestationHandle(handle string) error {
	if reservedAttestationHandle(handle) {
		return errReservedAttestationHandle
	}
	return nil
}

// ErrNoSuccessorAttestationKey is returned when the signer has no attestation key.
var ErrNoSuccessorAttestationKey = errors.New("signing: the PCAS successor attestation key is not provisioned; run trstctl-signer --pcas-successor-attestation-key on the signer host")

// AttestPCASSuccessorKey signs the binding of a successor key the signer holds.
// It refuses unless the signer holds a (not revoked) key at the tenant-bound
// handle for the epoch, so it can only vouch for keys the signer itself holds.
func (s *Server) AttestPCASSuccessorKey(_ context.Context, req *signerpb.AttestPCASSuccessorKeyRequest) (*signerpb.AttestPCASSuccessorKeyResponse, error) {
	if req == nil || req.GetTenantId() == "" || req.GetIdentityId() == "" || req.GetSuccessorEpoch() == 0 ||
		len(req.GetTenantId()) > 64 || len(req.GetIdentityId()) > 2048 {
		return nil, status.Error(codes.InvalidArgument, "incomplete or oversized successor attestation request")
	}
	handle := succession.TenantKeyHandle(req.GetTenantId(), req.GetIdentityId(), req.GetSuccessorEpoch())
	successor, err := s.lookupSigningInside(&signerpb.KeyHandle{Id: handle})
	if status.Code(err) == codes.NotFound && req.GetSuccessorAlgorithm() != signerpb.Algorithm_ALGORITHM_UNSPECIFIED {
		// No key is bound at the epoch handle yet: attest the workload-held
		// successor pending for the requested algorithm (N0273). The attested
		// binding names the tenant, identity and epoch either way.
		alg, algErr := algorithmFromProto(req.GetSuccessorAlgorithm())
		if algErr != nil {
			return nil, algErr
		}
		successor, err = s.lookupSigningInside(&signerpb.KeyHandle{Id: succession.TenantPendingKeyHandle(
			req.GetTenantId(), req.GetIdentityId(), req.GetSuccessorEpoch(), alg)})
	}
	if status.Code(err) == codes.NotFound {
		return nil, status.Error(codes.FailedPrecondition, "signer holds no successor key for this tenant, identity and epoch")
	}
	if err != nil {
		return nil, err
	}
	attestor, err := s.lookupHeld(&signerpb.KeyHandle{Id: succession.SuccessorAttestationHandle})
	if status.Code(err) == codes.NotFound {
		return nil, status.Error(codes.FailedPrecondition, ErrNoSuccessorAttestationKey.Error())
	}
	if err != nil {
		return nil, err
	}
	if attestor.signer.Algorithm() != succession.SuccessorAttestationAlgorithm {
		return nil, status.Error(codes.Internal, "successor attestation key has an unexpected algorithm")
	}
	alg := successor.signer.Algorithm()
	pub := successor.signer.Public().DER
	msg, err := succession.SuccessorAttestationMessage(req.GetTenantId(), req.GetIdentityId(), req.GetSuccessorEpoch(), alg, pub)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "%v", err)
	}
	sig, err := crypto.SignMessage(attestor.signer, msg)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "attest successor key: %v", err)
	}
	return &signerpb.AttestPCASSuccessorKeyResponse{
		Algorithm: s.keyspec.ProtoFromAlgorithm(alg), PublicKeyDer: pub, Signature: sig,
	}, nil
}

// ProvisionPCASSuccessorAttestationKey returns the public half of the attestation
// key, generating the key inside the signer keystore on first use. It is the only
// code that creates the key. A shared keystore custody lock keeps a one-shot
// operator command and a serving signer from each creating a different key.
func (s *Server) ProvisionPCASSuccessorAttestationKey() (crypto.PublicKey, error) {
	if s.store != nil {
		unlock, err := s.store.lockCustodyFile("pcas-successor-attestation.lock")
		if err != nil {
			return crypto.PublicKey{}, fmt.Errorf("signing: lock successor attestation custody: %w", err)
		}
		defer unlock()
	}
	handle := &signerpb.KeyHandle{Id: succession.SuccessorAttestationHandle}
	if held, err := s.lookupHeld(handle); err == nil {
		return s.attestationPublic(held)
	} else if status.Code(err) != codes.NotFound {
		return crypto.PublicKey{}, err
	}
	ls, err := s.keyspec.GenerateSigningKeyFromProto(s.keyspec.ProtoFromAlgorithm(succession.SuccessorAttestationAlgorithm))
	if err != nil {
		return crypto.PublicKey{}, fmt.Errorf("signing: generate successor attestation key: %w", err)
	}
	if err := ceremonyCheck(ls); err != nil {
		ls.Destroy()
		return crypto.PublicKey{}, fmt.Errorf("signing: successor attestation key ceremony check: %w", err)
	}
	held := &heldKey{signer: ls, constraints: keyConstraints{custodyOnly: true}}
	if err := s.mintHeldKeyUnchecked(succession.SuccessorAttestationHandle, held); err != nil {
		ls.Destroy()
		return crypto.PublicKey{}, fmt.Errorf("signing: persist successor attestation key: %w", err)
	}
	return s.attestationPublic(held)
}

func (s *Server) attestationPublic(held *heldKey) (crypto.PublicKey, error) {
	if held.signer.Algorithm() != succession.SuccessorAttestationAlgorithm {
		return crypto.PublicKey{}, errors.New("signing: successor attestation key has an unexpected algorithm")
	}
	return held.signer.Public(), nil
}

// ProvisionPCASSuccessorAttestationKey opens the keystore, returns the attestation
// public key and creates the key if absent. The one-shot operator command uses it;
// it loads no other key, so it needs no key factory beyond the core one. A serving
// signer on the same keystore finds the key on its next attestation.
func ProvisionPCASSuccessorAttestationKey(store *KeyStore) (crypto.PublicKey, error) {
	if store == nil {
		return crypto.PublicKey{}, errors.New("signing: a keystore is required")
	}
	s := &Server{keys: make(map[string]*heldKey), revocations: make(map[string]KeyRevocation), serving: true,
		store: store, keyspec: defaultKeyFactory{}, gatedDestroyStreams: newLimiter(2)}
	store.withKeyFactory(s.keyspec)
	defer func() {
		s.mu.Lock()
		for id, held := range s.keys {
			held.signer.Destroy()
			delete(s.keys, id)
		}
		s.mu.Unlock()
	}()
	pub, err := s.ProvisionPCASSuccessorAttestationKey()
	if err != nil {
		return crypto.PublicKey{}, err
	}
	return crypto.PublicKey{Algorithm: pub.Algorithm, DER: append([]byte(nil), pub.DER...)}, nil
}
