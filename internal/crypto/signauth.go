// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"encoding/binary"
	"errors"

	"trstctl.com/trstctl/internal/crypto/secret"
)

// Sign-intent attestation / dual-control (RED-003, SIGNER-003 follow-on).
//
// The isolated signer (AN-4) custodies key BYTES; it has never inspected business
// intent — by design the control plane is the policy/RA gate and the signer signs
// the digest it is handed. SIGNER-002/003 added per-key purpose+algorithm
// constraints, which bound WHICH key class a caller may use but not WHAT content
// it signs: a principal that reaches the signer socket with the issuing-CA handle
// and asserts purpose=CA_SIGN can still have the CA key sign sha256(<arbitrary
// attacker TBS>) — the "forge-the-fleet" residual (RED-003).
//
// SignIntent closes that residual for the crown-jewel key classes by binding a
// Sign to an INDEPENDENT authorization that socket access alone cannot forge. An
// approval authority (a dual-control officer, an out-of-band approver, or an
// approval service outside the digest-choosing control-plane process) computes a
// keyed authorization token over the EXACT signing tuple — the key handle, the
// asserted purpose, the hash/padding, and the digest itself. The signer,
// configured with verifier material for the same secret, recomputes and verifies
// the token before it will use a dual-control key. Because the token commits to
// the digest, it authorizes one specific to-be-signed object and cannot be
// replayed to sign different bytes; because production token minting is outside
// the control-plane process, a control-plane/socket compromise cannot mint tokens
// offline.
//
// The MAC lives behind the crypto boundary (AN-3): the authorizer key is a
// secret.Buffer ([]byte, mlock'd — AN-8), and the token is HMAC-SHA256. The signer
// imports only internal/crypto, never crypto/* directly.

// ErrNoSignAuthorizer is returned when an authorizer secret is absent.
var ErrNoSignAuthorizer = errors.New("crypto: sign authorizer not configured")

// SignIntent is the exact tuple a dual-control authorization commits to. Every
// field that influences the produced signature is bound, so a token authorizes
// one specific signing operation and nothing else. KeyHandle and Purpose are the
// signer's enum value (an int, carried as the proto KeyPurpose), kept as a plain
// integer here so internal/crypto does not import the signer proto (the signer
// passes its own enum's int value through).
type SignIntent struct {
	KeyHandle string // the signer key-handle id the signature is requested against
	Purpose   int32  // the asserted KeyPurpose enum value
	Hash      Hash   // the digest algorithm
	Padding   RSAPadding
	Digest    []byte // the exact pre-computed digest to be signed
	// Message, when set, is the exact content Digest was computed over: the
	// to-be-signed certificate or CRL body, or the gated-destruction request.
	// It is not part of the token (the digest already commits to it). It is
	// for the approval authority, which must hash it, compare the result with
	// Digest, and decide on what the content says. An authority that approves
	// from Digest alone approves whatever its caller chose to hash.
	Message []byte
	// Approval names the tenant, authenticated principal and durable
	// operation the signature is for, when the caller knows them. Like Message
	// it is not part of the token; it tells the approval authority whom to
	// hold to account and which recorded operation to check (M0012).
	Approval SignApproval
}

// SignApproval is the request context shown to a dual-control approval
// authority. Empty fields were not known on the signing path.
type SignApproval struct {
	TenantID    string
	Principal   string
	OperationID string
}

// WithMessage returns the intent carrying message, when message hashes to the
// intent's digest under the intent's hash. A message that does not is dropped,
// so an approver is never shown content other than what will be signed.
func (si SignIntent) WithMessage(message []byte) SignIntent {
	si.Message = nil
	if len(message) == 0 || si.Hash == "" || si.Hash == HashNone {
		return si
	}
	digest, err := Digest(si.Hash, message)
	if err != nil || !ConstantTimeEqual(digest, si.Digest) {
		return si
	}
	si.Message = append([]byte(nil), message...)
	return si
}

// canonicalBytes serializes a SignIntent into an unambiguous, length-prefixed byte
// string so two different intents can never collide under the MAC (a naive
// concatenation would let an attacker shift bytes between fields). A fixed domain
// tag separates this MAC's input space from any other use of the same key.
func (si SignIntent) canonicalBytes() []byte {
	const domain = "trstctl/sign-intent/v1\x00"
	var out []byte
	out = append(out, domain...)
	out = appendLenPrefixed(out, []byte(si.KeyHandle))
	var p [4]byte
	binary.BigEndian.PutUint32(p[:], uint32(si.Purpose)) // #nosec G115 -- enum purpose and bounded message length framing (CWE-190)
	out = append(out, p[:]...)
	out = appendLenPrefixed(out, []byte(string(si.Hash)))
	out = appendLenPrefixed(out, []byte(string(si.Padding)))
	out = appendLenPrefixed(out, si.Digest)
	return out
}

func appendLenPrefixed(dst, b []byte) []byte {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(b))) // #nosec G115 -- enum purpose and bounded message length framing (CWE-190)
	dst = append(dst, l[:]...)
	dst = append(dst, b...)
	return dst
}

// SignAuthorizer mints and verifies dual-control sign authorizations. Its key is
// held in a locked secret buffer (AN-8). The approval side calls Authorize; the
// signer side (which should hold a verify-only authorizer) calls Verify. The two
// sides share the same secret out of band — it is NOT the signer's private key and
// never travels the Sign RPC.
type SignAuthorizer struct {
	key *secret.Buffer
}

// NewSignAuthorizer builds an authorizer from a shared secret. The secret is
// copied into locked memory; the caller should wipe its own copy. A short or empty
// secret is rejected so a misconfiguration cannot create a trivially-forgeable
// gate.
func NewSignAuthorizer(sharedSecret []byte) (*SignAuthorizer, error) {
	if len(sharedSecret) < 16 {
		return nil, errors.New("crypto: sign authorizer secret must be at least 16 bytes")
	}
	buf, err := secret.NewFrom(sharedSecret)
	if err != nil {
		return nil, err
	}
	return &SignAuthorizer{key: buf}, nil
}

// Authorize returns the authorization token for intent: HMAC-SHA256 over the
// intent's canonical bytes under the shared secret. The token is not secret
// itself, but it cannot be produced without the secret.
func (a *SignAuthorizer) Authorize(intent SignIntent) ([]byte, error) {
	if a == nil || a.key == nil {
		return nil, ErrNoSignAuthorizer
	}
	var mac []byte
	if err := a.key.Use(func(k []byte) error {
		mac = HMACSHA256(k, intent.canonicalBytes())
		return nil
	}); err != nil {
		if errors.Is(err, secret.ErrDestroyed) {
			return nil, errors.New("crypto: sign authorizer destroyed")
		}
		return nil, err
	}
	return mac, nil
}

// Verify reports whether token is a valid authorization for intent, comparing in
// constant time. A nil authorizer or empty token fails closed.
func (a *SignAuthorizer) Verify(intent SignIntent, token []byte) bool {
	if a == nil || a.key == nil || len(token) == 0 {
		return false
	}
	want, err := a.Authorize(intent)
	if err != nil {
		return false
	}
	defer secret.Wipe(want)
	return ConstantTimeEqual(want, token)
}

// Destroy zeroizes the authorizer's secret. It is idempotent.
func (a *SignAuthorizer) Destroy() {
	if a != nil && a.key != nil {
		a.key.Destroy()
	}
}
