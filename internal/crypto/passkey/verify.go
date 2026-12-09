// SPDX-License-Identifier: BUSL-1.1

package passkey

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"math/big"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

const MaxResponseSize = 64 << 10
const ChallengeSize = 32

// ErrVerification omits challenges, browser data and underlying parser errors.
var ErrVerification = errors.New("passkey verification failed")

type Credential struct {
	ID             []byte
	PublicKey      []byte // COSE-encoded public parameters only.
	RPID           string
	Counter        uint32
	BackupEligible bool
}

type Assertion struct {
	Counter  uint32
	BackedUp bool
}

var parameters = []protocol.CredentialParameter{
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgRS256},
}

func (p Party) accepts(challenge, response []byte) bool {
	return p.origin != "" && p.id != "" && len(challenge) == ChallengeSize && len(response) > 0 && len(response) <= MaxResponseSize
}

func (p Party) matches(credential protocol.ParsedPublicKeyCredential, client protocol.CollectedClientData, data protocol.AuthenticatorData) bool {
	hash := sha256.Sum256([]byte(p.id))
	_, appID := credential.ClientExtensionResults["appid"]
	return !appID && !client.CrossOrigin && client.TopOrigin == "" && client.Origin == p.origin &&
		len(credential.RawID) > 0 && len(credential.RawID) <= 1023 &&
		credential.ID == base64.RawURLEncoding.EncodeToString(credential.RawID) &&
		subtle.ConstantTimeCompare(hash[:], data.RPIDHash) == 1 &&
		(!data.Flags.HasBackupState() || data.Flags.HasBackupEligible())
}

// The credential properties extension is optional. A browser that reports a
// non-discoverable credential cannot use it for username-free local sign-in.
func supportsDiscoverableLogin(results protocol.AuthenticationExtensionsClientOutputs) bool {
	value, present := results["credProps"]
	if !present {
		return true
	}
	props, ok := value.(map[string]any)
	if !ok {
		return false
	}
	resident, reported := props["rk"]
	return !reported || resident == true
}

func (p Party) VerifyRegistration(challenge, response []byte) (Credential, error) {
	if !p.accepts(challenge, response) {
		return Credential{}, ErrVerification
	}
	r, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return Credential{}, ErrVerification
	}
	object := r.Response.AttestationObject
	d := object.AuthData
	if !supportsDiscoverableLogin(r.ClientExtensionResults) || object.Format != "none" || !d.Flags.HasAttestedCredentialData() || !bytes.Equal(r.RawID, d.AttData.CredentialID) ||
		!p.matches(r.ParsedPublicKeyCredential, r.Response.CollectedClientData, d) {
		return Credential{}, ErrVerification
	}
	_, err = r.Verify(base64.RawURLEncoding.EncodeToString(challenge), p.id, []string{p.origin}, nil, protocol.TopOriginExplicitVerificationMode, false, true, true, nil, parameters)
	if err != nil {
		return Credential{}, ErrVerification
	}
	key, err := publicParameters(d.AttData.CredentialPublicKey)
	if err != nil {
		return Credential{}, ErrVerification
	}
	return Credential{ID: bytes.Clone(r.RawID), PublicKey: key, RPID: p.id, Counter: d.Counter, BackupEligible: d.Flags.HasBackupEligible()}, nil
}

func publicParameters(raw []byte) ([]byte, error) {
	key, err := webauthncose.ParsePublicKey(raw)
	if err != nil {
		return nil, ErrVerification
	}
	switch k := key.(type) {
	case webauthncose.EC2PublicKeyData:
		if k.Algorithm != int64(webauthncose.AlgES256) || k.Curve != int64(webauthncose.P256) {
			return nil, ErrVerification
		}
	case webauthncose.RSAPublicKeyData:
		bits := new(big.Int).SetBytes(k.Modulus).BitLen()
		if k.Algorithm != int64(webauthncose.AlgRS256) || bits < 2048 || bits > 8192 {
			return nil, ErrVerification
		}
	default:
		return nil, ErrVerification
	}
	// The decoded structure contains just kty, alg and the public key fields.
	return webauthncbor.Marshal(key)
}

// AssertionID selects the stored public key. Possession is established only
// by VerifyAssertion after that key has been reopened under tenant custody.
func AssertionID(response []byte) ([]byte, error) {
	if len(response) == 0 || len(response) > MaxResponseSize {
		return nil, ErrVerification
	}
	r, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil || len(r.RawID) == 0 || len(r.RawID) > 1023 || r.ID != base64.RawURLEncoding.EncodeToString(r.RawID) {
		return nil, ErrVerification
	}
	return bytes.Clone(r.RawID), nil
}

func (p Party) VerifyAssertion(challenge, handle []byte, key Credential, response []byte) (Assertion, error) {
	if !p.accepts(challenge, response) || len(handle) != 32 || key.RPID != p.id {
		return Assertion{}, ErrVerification
	}
	r, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return Assertion{}, ErrVerification
	}
	d := r.Response.AuthenticatorData
	if d.Flags.HasAttestedCredentialData() || key.BackupEligible != d.Flags.HasBackupEligible() ||
		!bytes.Equal(key.ID, r.RawID) || subtle.ConstantTimeCompare(handle, r.Response.UserHandle) != 1 ||
		!p.matches(r.ParsedPublicKeyCredential, r.Response.CollectedClientData, d) {
		return Assertion{}, ErrVerification
	}
	if err := r.Verify(base64.RawURLEncoding.EncodeToString(challenge), p.id, "", []string{p.origin}, nil, protocol.TopOriginExplicitVerificationMode, false, true, true, key.PublicKey); err != nil {
		return Assertion{}, ErrVerification
	}
	return Assertion{Counter: d.Counter, BackedUp: d.Flags.HasBackupState()}, nil
}

// AdvanceCounter retains the highest signed nonzero counter and flags a decrease.
// Synced authenticators may always report zero.
func AdvanceCounter(previous, observed uint32) (highest uint32, decreased bool) {
	return max(previous, observed), observed != 0 && observed < previous
}
