// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	stdcrypto "crypto"
	"crypto/rsa"
	"encoding/asn1"
	"io"
)

// scepImplicitRejectionKey is the RA key as the CMS library sees it for a SCEP
// request (C0153, C0156). A PKIOperation carries RSA PKCS#1 v1.5 key transport
// from an unauthenticated peer. Decrypting it the plain way fails early on bad
// padding, which is the difference a Bleichenbacher oracle measures. With the
// content key length known, the block is instead decrypted with implicit
// rejection: bad padding yields a random key of the right length and no error,
// so a forged block and a well-formed one do the same work and both end in the
// content decryption and the CSR parse.
type scepImplicitRejectionKey struct {
	key           *rsa.PrivateKey
	sessionKeyLen int
}

func (k scepImplicitRejectionKey) Public() stdcrypto.PublicKey { return k.key.Public() }

func (k scepImplicitRejectionKey) Decrypt(rand io.Reader, ciphertext []byte, opts stdcrypto.DecrypterOpts) ([]byte, error) {
	// SCEP (RFC 8894) clients encrypt the content key with RSA PKCS #1 v1.5;
	// the protocol offers no other key transport for RSA recipients.
	if o, ok := opts.(*rsa.PKCS1v15DecryptOptions); ok && o.SessionKeyLen == 0 && k.sessionKeyLen > 0 { //nolint:staticcheck // RFC 8894 key transport; implicit rejection (SessionKeyLen) is the mitigation.
		opts = &rsa.PKCS1v15DecryptOptions{SessionKeyLen: k.sessionKeyLen} //nolint:staticcheck // RFC 8894 key transport; implicit rejection (SessionKeyLen) is the mitigation.
	}
	return k.key.Decrypt(rand, ciphertext, opts)
}

var cmsContentKeyLengths = []struct {
	oid asn1.ObjectIdentifier
	len int
}{
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}, 32}, // AES-256-CBC
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 46}, 32}, // AES-256-GCM
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}, 16},  // AES-128-CBC
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 6}, 16},  // AES-128-GCM
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}, 24},         // DES-EDE3-CBC
	{asn1.ObjectIdentifier{1, 3, 14, 3, 2, 7}, 8},                // DES-CBC
}

// cmsEnvelopeContentKeyLen reads the content-encryption algorithm of a DER
// CMS EnvelopedData and returns its key length in bytes, or 0 when the
// envelope is not plain DER or names an algorithm this package does not know.
// The algorithm identifier is public, so reading it reveals nothing.
func cmsEnvelopeContentKeyLen(envelopeDER []byte) int {
	var outer asn1.RawValue
	if rest, err := asn1.Unmarshal(envelopeDER, &outer); err != nil || len(rest) != 0 ||
		outer.Class != asn1.ClassUniversal || outer.Tag != asn1.TagSequence {
		return 0
	}
	var contentType asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(outer.Bytes, &contentType)
	if err != nil {
		return 0
	}
	var wrapped, enveloped asn1.RawValue
	if _, err := asn1.Unmarshal(rest, &wrapped); err != nil ||
		wrapped.Class != asn1.ClassContextSpecific || wrapped.Tag != 0 {
		return 0
	}
	if _, err := asn1.Unmarshal(wrapped.Bytes, &enveloped); err != nil ||
		enveloped.Class != asn1.ClassUniversal || enveloped.Tag != asn1.TagSequence {
		return 0
	}
	// EnvelopedData ::= version, [0] originatorInfo OPTIONAL, recipientInfos
	// SET, encryptedContentInfo SEQUENCE, ...: the first universal SEQUENCE
	// member is the EncryptedContentInfo.
	for body := enveloped.Bytes; len(body) > 0; {
		var member asn1.RawValue
		next, err := asn1.Unmarshal(body, &member)
		if err != nil {
			return 0
		}
		body = next
		if member.Class != asn1.ClassUniversal || member.Tag != asn1.TagSequence {
			continue
		}
		var innerType asn1.ObjectIdentifier
		afterType, err := asn1.Unmarshal(member.Bytes, &innerType)
		if err != nil {
			return 0
		}
		var algorithm asn1.RawValue
		if _, err := asn1.Unmarshal(afterType, &algorithm); err != nil ||
			algorithm.Class != asn1.ClassUniversal || algorithm.Tag != asn1.TagSequence {
			return 0
		}
		var oid asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(algorithm.Bytes, &oid); err != nil {
			return 0
		}
		for _, known := range cmsContentKeyLengths {
			if known.oid.Equal(oid) {
				return known.len
			}
		}
		return 0
	}
	return 0
}
