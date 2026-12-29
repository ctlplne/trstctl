// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/attest/tpmquote"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
)

// A TPM quote challenge (C0385, C0093) is a short value the control plane
// hands out and a node has its TPM quote. It carries its own expiry and a
// keyed check value, so any replica can tell its own challenges without a
// lookup; the ledger then records the one public key it was used with.
//
//	version (1) | expiry, unix seconds (8) | random (16) | check value (32)
//
// The check value is HMAC-SHA-256 under a key derived from the deployment key
// over a label, the tenant, and the first 25 bytes. A challenge is not a
// secret and is not bound to the caller who asked for it: holding one gives
// nothing without the TPM, whose quote must cover it and the requested key.
const (
	tpmChallengeVersion  = 1
	tpmChallengeBodySize = 1 + 8 + 16
	tpmChallengeSize     = tpmChallengeBodySize + 32
	tpmChallengeKeyLabel = "trstctl.attestation.tpm-quote-challenge.v1"

	// tpmChallengeTTL is how long a node has to quote a challenge and present
	// it. A TPM quote takes well under a second; the rest is network and retry.
	tpmChallengeTTL = 5 * time.Minute

	// tpmChallengeResume is how long a challenge that was used in time stays
	// presentable with the same public key, so a request that waits for an
	// approval can be completed with the envelope it was opened with.
	tpmChallengeResume = 7 * 24 * time.Hour
)

var tpmChallengeKey struct {
	sync.RWMutex
	key []byte
}

// attachAttestationChallengeKey derives the challenge key from the deployment
// key, so every replica accepts the challenges any replica issued. A key that
// cannot derive (a test double) leaves a per-process random key: challenges
// still work, on the replica that issued them.
func attachAttestationChallengeKey(deployment sealKeyWrapper) {
	deriver, ok := deployment.(privacyRefDeriver)
	if !ok {
		return
	}
	key, err := deriver.DerivedDigest([]byte(tpmChallengeKeyLabel), nil)
	if err != nil || len(key) == 0 {
		return
	}
	tpmChallengeKey.Lock()
	tpmChallengeKey.key = append([]byte(nil), key...)
	tpmChallengeKey.Unlock()
}

func attestationChallengeKey() ([]byte, error) {
	tpmChallengeKey.RLock()
	key := tpmChallengeKey.key
	tpmChallengeKey.RUnlock()
	if len(key) != 0 {
		return key, nil
	}
	tpmChallengeKey.Lock()
	defer tpmChallengeKey.Unlock()
	if len(tpmChallengeKey.key) == 0 {
		random, err := crypto.RandomBytes(32)
		if err != nil {
			return nil, err
		}
		tpmChallengeKey.key = random
	}
	return tpmChallengeKey.key, nil
}

func tpmChallengeCheckValue(key []byte, tenantID string, body []byte) []byte {
	wire := make([]byte, 0, len(tpmChallengeKeyLabel)+1+len(tenantID)+1+len(body))
	wire = append(wire, tpmChallengeKeyLabel...)
	wire = append(wire, 0)
	wire = append(wire, tenantID...)
	wire = append(wire, 0)
	wire = append(wire, body...)
	return crypto.HMACSHA256(key, wire)
}

// issueTPMChallenge makes a challenge for tenantID that expires after
// tpmChallengeTTL.
func issueTPMChallenge(tenantID string, now time.Time) ([]byte, time.Time, error) {
	if tenantID == "" {
		return nil, time.Time{}, errors.New("a tenant is required to issue an attestation challenge")
	}
	key, err := attestationChallengeKey()
	if err != nil {
		return nil, time.Time{}, err
	}
	random, err := crypto.RandomBytes(16)
	if err != nil {
		return nil, time.Time{}, err
	}
	expires := now.UTC().Add(tpmChallengeTTL).Truncate(time.Second)
	body := make([]byte, 0, tpmChallengeSize)
	body = append(body, tpmChallengeVersion)
	body = binary.BigEndian.AppendUint64(body, uint64(expires.Unix())) // #nosec G115 -- a current Unix time is positive (CWE-190)
	body = append(body, random...)
	return append(body, tpmChallengeCheckValue(key, tenantID, body)...), expires, nil
}

var (
	errTPMChallengeUnknown = errors.New("this control plane did not issue the challenge for this tenant")
	errTPMChallengeExpired = errors.New("the challenge has expired; request a new one")
	errTPMChallengeSpent   = errors.New("the challenge was already used with a different public key")
)

// tpmChallengeChecker returns the check a TPM attestor runs on a quote's
// challenge: issued here for this tenant, first used before it expired, and
// never used with another public key. The use is recorded in the tenant's
// ledger.
func tpmChallengeChecker(st *store.Store, tenantID string, now func() time.Time) tpmquote.ChallengeChecker {
	return func(ctx context.Context, challenge, publicKey []byte) error {
		if len(challenge) != tpmChallengeSize || challenge[0] != tpmChallengeVersion {
			return errTPMChallengeUnknown
		}
		key, err := attestationChallengeKey()
		if err != nil {
			return err
		}
		body, check := challenge[:tpmChallengeBodySize], challenge[tpmChallengeBodySize:]
		if !crypto.ConstantTimeEqual(check, tpmChallengeCheckValue(key, tenantID, body)) {
			return errTPMChallengeUnknown
		}
		at := time.Now()
		if now != nil {
			at = now()
		}
		expires := time.Unix(int64(binary.BigEndian.Uint64(body[1:9])), 0) // #nosec G115 -- the value was written by issueTPMChallenge and is authenticated above (CWE-190)
		if st == nil {
			return errors.New("the challenge ledger is unavailable")
		}
		// An expired challenge passes only if it was used in time with this
		// same key: a retry, or the completion of a request that waited for
		// approval. The ledger keeps a use for tpmChallengeResume.
		err = st.SpendAttestationChallenge(ctx, tenantID, "tpm", crypto.SHA256Hex(challenge),
			crypto.SHA256Hex(append([]byte("tpm-challenge-key-v1\x00"), publicKey...)), at.Before(expires), at.Add(-tpmChallengeResume))
		switch {
		case errors.Is(err, store.ErrAttestationChallengeSpent):
			return errTPMChallengeSpent
		case errors.Is(err, store.ErrAttestationChallengeUnused):
			return errTPMChallengeExpired
		}
		return err
	}
}

// withTPMRequest gives each TPM attestor the request's challenge check and
// the public key the credential is requested for, so its quote must be made
// for this request, also where several trust sources of the tenant share the
// method. Other methods pass through unchanged.
func withTPMRequest(attestors []attest.Attestor, st *store.Store, tenantID string, publicKey []byte) []attest.Attestor {
	out := make([]attest.Attestor, 0, len(attestors))
	for _, a := range attestors {
		switch of := a.(type) {
		case trustSourceAttestor:
			of.Attestor = withTPMRequest([]attest.Attestor{of.Attestor}, st, tenantID, publicKey)[0]
			a = of
		case multiAttestor:
			of.attestors = withTPMRequest(of.attestors, st, tenantID, publicKey)
			a = of
		case *tpmquote.Attestor:
			if of == nil {
				break
			}
			bound := *of
			bound.PublicKey = append([]byte(nil), publicKey...)
			if bound.Challenge == nil {
				bound.Challenge = tpmChallengeChecker(st, tenantID, bound.Now)
			}
			a = &bound
		}
		out = append(out, a)
	}
	return out
}

// IssueAttestationChallenge implements api.AttestationChallengeIssuer. It
// writes nothing: the challenge carries its own expiry and check value.
func (*Server) IssueAttestationChallenge(_ context.Context, tenantID, method string) (api.AttestationChallenge, error) {
	if method != "tpm" {
		return api.AttestationChallenge{}, api.ErrAttestationChallengeMethod
	}
	challenge, expires, err := issueTPMChallenge(tenantID, time.Now())
	if err != nil {
		return api.AttestationChallenge{}, err
	}
	return api.AttestationChallenge{Method: method, Challenge: challenge, ExpiresAt: expires}, nil
}
