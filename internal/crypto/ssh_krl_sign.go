// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// An OpenSSH KRL may end in one or more signature sections (PROTOCOL.krl):
//
//	byte    KRL_SECTION_SIGNATURE (4)
//	string  signature_key   (the public key in SSH wire form)
//	string  signature       (an SSH signature over every byte up to here: the list, the
//	                         section's type and signature_key)
//
// OpenSSH up to 9.x checks the signature and refuses a list with a wrong one; later versions
// ignore it, and ssh-keygen cannot write one. The control plane signs the list with its SSH CA
// key in the signer, so a host that pins the CA can tell who made the list it holds.

const (
	sshKRLMagic            = "SSHKRL\n\x00"
	sshKRLSectionSignature = 4
	sshKRLMaxBytes         = 16 << 20
)

// ErrSSHKRLSignature is returned for a KRL whose signature is missing, is not
// from a trusted key, or does not match the list.
var ErrSSHKRLSignature = errors.New("crypto: SSH KRL signature is not valid")

type sshKRLSignature struct {
	key, signature []byte
	signedLength   int
}

// splitSSHKRL returns the length of the list without its signature sections
// and the signature sections it ends in. A list whose sections are cut off or
// that holds a signature before another section is refused.
func splitSSHKRL(data []byte) (int, []sshKRLSignature, error) {
	if len(data) < 8+4+8+8+8+4+4 || len(data) > sshKRLMaxBytes || !bytes.HasPrefix(data, []byte(sshKRLMagic)) {
		return 0, nil, errors.New("crypto: not an OpenSSH KRL")
	}
	pos := 8 + 4 + 8 + 8 + 8
	for i := 0; i < 2; i++ { // reserved, comment
		next, err := skipSSHString(data, pos)
		if err != nil {
			return 0, nil, err
		}
		pos = next
	}
	unsigned := -1
	var signatures []sshKRLSignature
	for pos < len(data) {
		start := pos
		kind := data[pos]
		pos++
		if kind == sshKRLSectionSignature {
			if unsigned < 0 {
				unsigned = start
			}
			keyEnd, err := skipSSHString(data, pos)
			if err != nil {
				return 0, nil, err
			}
			sigEnd, err := skipSSHString(data, keyEnd)
			if err != nil {
				return 0, nil, err
			}
			signatures = append(signatures, sshKRLSignature{
				key: data[pos+4 : keyEnd], signature: data[keyEnd+4 : sigEnd], signedLength: keyEnd,
			})
			pos = sigEnd
			continue
		}
		if unsigned >= 0 {
			return 0, nil, errors.New("crypto: an OpenSSH KRL section follows a signature")
		}
		next, err := skipSSHString(data, pos)
		if err != nil {
			return 0, nil, err
		}
		pos = next
	}
	if unsigned < 0 {
		unsigned = len(data)
	}
	return unsigned, signatures, nil
}

func skipSSHString(data []byte, pos int) (int, error) {
	if pos < 0 || pos+4 > len(data) {
		return 0, errors.New("crypto: OpenSSH KRL is cut off")
	}
	length := int(binary.BigEndian.Uint32(data[pos:]))
	if length < 0 || length > len(data)-pos-4 {
		return 0, errors.New("crypto: OpenSSH KRL is cut off")
	}
	return pos + 4 + length, nil
}

// SSHKRLContent returns an OpenSSH KRL without its signature sections. Two
// signatures of one list differ; this does not, so a digest of it names the
// list whoever signed it.
func SSHKRLContent(krl []byte) []byte {
	length, _, err := splitSSHKRL(krl)
	if err != nil {
		return krl
	}
	return krl[:length]
}

// SignSSHKRL appends a signature section made with the SSH CA key. The key
// stays in the signer. krl must be a list without signatures.
func SignSSHKRL(caSigner DigestSigner, krl []byte) ([]byte, error) {
	length, existing, err := splitSSHKRL(krl)
	if err != nil {
		return nil, err
	}
	if len(existing) != 0 || length != len(krl) {
		return nil, errors.New("crypto: the SSH KRL is signed already")
	}
	authority, err := sshSignerFromDigestSigner(caSigner)
	if err != nil {
		return nil, err
	}
	signed := make([]byte, 0, len(krl)+256)
	signed = append(signed, krl...)
	signed = append(signed, sshKRLSectionSignature)
	signed = appendSSHString(signed, authority.PublicKey().Marshal())
	signature, err := authority.Sign(rand.Reader, signed)
	if err != nil {
		return nil, fmt.Errorf("crypto: sign SSH KRL: %w", err)
	}
	return appendSSHString(signed, ssh.Marshal(signature)), nil
}

func appendSSHString(out, value []byte) []byte {
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(value))) // #nosec G115 -- a key or signature, far under the uint32 bound (CWE-190)
	return append(append(out, size[:]...), value...)
}

// VerifySSHKRL checks that a trusted key signed the list. trusted holds authorized_keys lines
// (the CA key file a host already pins). It returns the SSH fingerprint of the
// key that signed.
func VerifySSHKRL(krl, trusted []byte) (string, error) {
	_, signatures, err := splitSSHKRL(krl)
	if err != nil {
		return "", err
	}
	if len(signatures) == 0 {
		return "", fmt.Errorf("%w: the list is not signed", ErrSSHKRLSignature)
	}
	trustedKeys := map[string]bool{}
	for rest := trusted; len(bytes.TrimSpace(rest)) > 0; {
		key, _, _, next, err := ssh.ParseAuthorizedKey(rest)
		if err != nil {
			return "", fmt.Errorf("crypto: read the trusted SSH keys: %w", err)
		}
		trustedKeys[string(key.Marshal())] = true
		rest = next
	}
	for _, candidate := range signatures {
		if !trustedKeys[string(candidate.key)] {
			continue
		}
		key, err := ssh.ParsePublicKey(candidate.key)
		if err != nil {
			continue
		}
		var signature ssh.Signature
		if ssh.Unmarshal(candidate.signature, &signature) != nil {
			continue
		}
		if key.Verify(krl[:candidate.signedLength], &signature) == nil {
			return ssh.FingerprintSHA256(key), nil
		}
	}
	return "", fmt.Errorf("%w: no trusted key signed this list", ErrSSHKRLSignature)
}
