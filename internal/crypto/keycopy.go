// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto/secret"
)

// A private key that two named places share travels from the agent that made it
// to the agent that uses the copy, sealed with the suite of KeyImportSuite to a
// one-time key of that receiver. Whoever carries it, the control plane included,
// holds only sealed bytes.
//
// The offer of a one-time key carries two signatures. The agent identity
// signature says which enrolled agent made it; the control plane runs the CA
// behind that identity, so it proves nothing against a control plane in wrong
// hands. The receiver key is a key that the receiving agent alone holds and that
// stays when its identity is renewed; an administrator of the sending host can
// pin it, and then no other receiver gets the copy.

const (
	// KeyCopySuite names how a copy of a private key is sealed.
	KeyCopySuite = KeyImportSuite + "-keycopy-v1"
	// KeyCopyOfferLifetime is how long a receiver's one-time key may be sealed to.
	KeyCopyOfferLifetime = 30 * 24 * time.Hour
	keyCopyOfferSkew     = 10 * time.Minute
	keyCopyOfferVersion  = 1
	receiverPinPrefix    = "sha256:"
)

// ErrKeyCopyOpen is the single failure for a sealed key that is not the one
// that was sealed for this receiver, run and certificate.
var ErrKeyCopyOpen = errors.New("crypto: this sealed private key is not for this agent, run, certificate and device")

// ErrKeyCopyMismatch says that an opened key is not the certificate's key.
var ErrKeyCopyMismatch = errors.New("crypto: the sealed private key does not belong to the certificate")

// KeyCopyPlace is where one copy may arrive: one tenant, rollout, run,
// destination, receiving agent and the device that the agent puts the key into.
type KeyCopyPlace struct {
	TenantID      string `json:"tenant_id"`
	RolloutID     string `json:"rollout_id"`
	RunID         string `json:"run_id"`
	DestinationID string `json:"destination_id"`
	Agent         string `json:"agent"`
	// Device is the receiving agent's own reading of its destination's settings.
	// A destination is only a number that the control plane gave out.
	Device string `json:"device"`
}

const maxKeyCopyDevice = 1024

// Validate requires every part, so no binding is left open.
func (p KeyCopyPlace) Validate() error {
	for _, part := range []string{p.TenantID, p.RolloutID, p.RunID, p.DestinationID, p.Agent} {
		if part == "" || len(part) > 256 || strings.ContainsRune(part, 0) {
			return errors.New("crypto: a copy of a private key needs a tenant, rollout, run, destination and receiving agent")
		}
	}
	if p.Device == "" || len(p.Device) > maxKeyCopyDevice || strings.ContainsRune(p.Device, 0) {
		return errors.New("crypto: a copy of a private key needs the device that the receiving agent puts it into")
	}
	return nil
}

func (p KeyCopyPlace) appendCanonical(out []byte) []byte {
	for _, part := range []string{p.TenantID, p.RolloutID, p.RunID, p.DestinationID, p.Agent, p.Device} {
		out = appendKeyImportField(out, []byte(part))
	}
	return out
}

// KeyCopyOffer is a receiver's one-time public key with what proves who made it.
// Nothing in it is secret.
type KeyCopyOffer struct {
	KeyCopyPlace
	Version   uint32 `json:"version"`
	Suite     string `json:"suite"`
	PublicKey []byte `json:"public_key"`
	IssuedAt  int64  `json:"issued_at_unix"`
	ExpiresAt int64  `json:"expires_at_unix"`
	// AgentCertificate is the receiving agent's enrollment certificate (DER).
	AgentCertificate []byte `json:"agent_certificate"`
	Signature        []byte `json:"signature"`
	// ReceiverKey is the public half of the receiver key (PKIX).
	ReceiverKey       []byte `json:"receiver_key"`
	ReceiverSignature []byte `json:"receiver_signature"`
}

// StatementSigner signs with an agent's enrollment key.
type StatementSigner interface {
	SignStatement(statement []byte) ([]byte, error)
}

// StatementVerifier checks that certDER is an agent certificate of this
// installation at the time at, and that it signed statement. It returns the
// tenant and the name that the certificate names.
type StatementVerifier func(certDER, statement, signature []byte, at time.Time) (tenantID, agent string, err error)

func (o KeyCopyOffer) transcript() ([]byte, error) {
	if o.Version != keyCopyOfferVersion || o.Suite != KeyCopySuite {
		return nil, errors.New("crypto: this offer of a one-time key has a version that this agent does not know; upgrade the older agent")
	}
	if err := o.Validate(); err != nil {
		return nil, err
	}
	if o.IssuedAt <= 0 || o.ExpiresAt-o.IssuedAt != int64(KeyCopyOfferLifetime/time.Second) {
		return nil, errors.New("crypto: invalid lifetime of a one-time key offer")
	}
	if _, err := hpke.MLKEM768P256().NewPublicKey(o.PublicKey); err != nil {
		return nil, errors.New("crypto: invalid one-time public key")
	}
	if err := validateKeyImportIdentity(o.ReceiverKey); err != nil {
		return nil, errors.New("crypto: invalid receiver key")
	}
	out := binary.BigEndian.AppendUint32([]byte("trstctl.key-copy.offer.v1\x00"), o.Version)
	out = appendKeyImportField(out, []byte(o.Suite))
	out = o.appendCanonical(out)
	out = appendKeyImportField(out, o.PublicKey)
	out = binary.AppendVarint(out, o.IssuedAt)
	out = binary.AppendVarint(out, o.ExpiresAt)
	out = appendKeyImportField(out, o.AgentCertificate)
	return appendKeyImportField(out, o.ReceiverKey), nil
}

// NewKeyCopyOffer signs a one-time public key for one place.
func NewKeyCopyOffer(place KeyCopyPlace, oneTime []byte, now time.Time, agent StatementSigner, agentCertDER []byte, receiver DigestSigner) (KeyCopyOffer, error) {
	if agent == nil || receiver == nil || receiver.Algorithm() != ECDSAP256 || len(agentCertDER) == 0 {
		return KeyCopyOffer{}, errors.New("crypto: an offer needs the agent's identity and its receiver key")
	}
	offer := KeyCopyOffer{
		KeyCopyPlace: place, Version: keyCopyOfferVersion, Suite: KeyCopySuite,
		PublicKey: append([]byte(nil), oneTime...), IssuedAt: now.Unix(), ExpiresAt: now.Add(KeyCopyOfferLifetime).Unix(),
		AgentCertificate: append([]byte(nil), agentCertDER...), ReceiverKey: receiver.Public().DER,
	}
	statement, err := offer.transcript()
	if err != nil {
		return KeyCopyOffer{}, err
	}
	if offer.Signature, err = agent.SignStatement(statement); err != nil {
		return KeyCopyOffer{}, err
	}
	if offer.ReceiverSignature, err = SignMessage(receiver, statement); err != nil {
		return KeyCopyOffer{}, err
	}
	return offer, nil
}

// Verify checks that the offer was made for exactly this place, that the named
// agent of this tenant made it, and that it is still current.
func (o KeyCopyOffer) Verify(want KeyCopyPlace, verify StatementVerifier, now time.Time) error {
	if o.KeyCopyPlace != want {
		return errors.New("crypto: the one-time key was offered for another tenant, rollout, run, destination, agent or device")
	}
	statement, err := o.transcript()
	if err != nil {
		return err
	}
	if now.Unix() >= o.ExpiresAt {
		return errors.New("crypto: the offer of the one-time key has expired; start the run again")
	}
	if now.Add(keyCopyOfferSkew).Unix() < o.IssuedAt {
		return errors.New("crypto: the offer of the one-time key is dated in the future; check the clocks of both hosts")
	}
	if len(o.ReceiverSignature) == 0 || VerifyMessage(o.ReceiverKey, statement, o.ReceiverSignature) != nil {
		return errors.New("crypto: the receiver key did not sign this offer")
	}
	if verify == nil {
		return errors.New("crypto: no way to check the receiving agent's identity")
	}
	tenantID, agent, err := verify(o.AgentCertificate, statement, o.Signature, time.Unix(o.IssuedAt, 0))
	if err != nil {
		return fmt.Errorf("crypto: the receiving agent's identity does not check: %w", err)
	}
	if tenantID != want.TenantID || agent != want.Agent {
		return errors.New("crypto: the offer is signed by another agent than the one that is named")
	}
	return nil
}

// ReceiverPin is how an administrator names this receiver in a host profile.
func (o KeyCopyOffer) ReceiverPin() string { return KeyCopyReceiverPin(o.ReceiverKey) }

// KeyCopyReceiverPin is the pin of a receiver key's public half.
func KeyCopyReceiverPin(publicDER []byte) string { return receiverPinPrefix + SHA256Hex(publicDER) }

// ValidKeyCopyReceiverPin reports whether pin is written as KeyCopyReceiverPin writes it.
func ValidKeyCopyReceiverPin(pin string) bool {
	digest, ok := strings.CutPrefix(pin, receiverPinPrefix)
	raw, err := hex.DecodeString(digest)
	return ok && err == nil && len(raw) == sha256.Size && digest == strings.ToLower(digest)
}

func keyCopyInfo(place KeyCopyPlace, certificateSPKI []byte) ([]byte, error) {
	if err := place.Validate(); err != nil {
		return nil, err
	}
	if len(certificateSPKI) == 0 {
		return nil, errors.New("crypto: a copy of a private key is bound to the certificate's public key")
	}
	digest := sha256.Sum256(certificateSPKI)
	out := place.appendCanonical([]byte("trstctl.key-copy.seal.v1\x00"))
	return append(out, digest[:]...), nil
}

// SealKeyCopy seals a PKCS #8 PEM private key for the receiver of an offer that
// the caller has verified. certificateSPKI is the public key of the certificate
// that the key belongs to.
func SealKeyCopy(offer KeyCopyOffer, certificateSPKI, keyPEM []byte) ([]byte, error) {
	info, err := keyCopyInfo(offer.KeyCopyPlace, certificateSPKI)
	if err != nil {
		return nil, err
	}
	if err := keyPEMHasPublic(keyPEM, certificateSPKI); err != nil {
		return nil, err
	}
	return SealKeyImport(offer.PublicKey, info, keyPEM)
}

// OpenKeyCopy opens a sealed copy with the one-time key of this place and
// checks that the key is the one of the certificate. The caller wipes the
// result.
func (k *KeyImportKey) OpenKeyCopy(place KeyCopyPlace, certificateSPKI, sealed []byte) ([]byte, error) {
	info, err := keyCopyInfo(place, certificateSPKI)
	if err != nil {
		return nil, err
	}
	keyPEM, err := k.Open(info, sealed)
	if errors.Is(err, ErrKeyImportOpen) {
		return nil, ErrKeyCopyOpen
	}
	if err != nil {
		return nil, err
	}
	if err := keyPEMHasPublic(keyPEM, certificateSPKI); err != nil {
		secret.Wipe(keyPEM)
		return nil, err
	}
	return keyPEM, nil
}

// keyPEMHasPublic reports whether keyPEM is exactly one unencrypted PKCS #8 key
// whose public half is publicDER. No error carries a byte of the key.
func keyPEMHasPublic(keyPEM, publicDER []byte) error {
	block, rest := pem.Decode(keyPEM)
	if block != nil {
		defer secret.Wipe(block.Bytes)
	}
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("crypto: a copy of a private key is one PKCS #8 PEM block")
	}
	info, err := InspectPrivateKey(keyPEM)
	if err != nil {
		return errors.New("crypto: the private key of the copy cannot be read")
	}
	if info.FingerprintSHA256 != SHA256Hex(publicDER) {
		return ErrKeyCopyMismatch
	}
	return nil
}

// CertificateRequestPublicKeyInfo returns the PKIX public key that a PKCS #10
// request asks to have certified.
func CertificateRequestPublicKeyInfo(csrDER []byte) ([]byte, error) {
	request, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("crypto: parse certificate request: %w", err)
	}
	return append([]byte(nil), request.RawSubjectPublicKeyInfo...), nil
}
