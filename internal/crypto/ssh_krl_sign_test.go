// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"golang.org/x/crypto/ssh"
)

// sshKRLFixture is a small unsigned list: header, comment and one empty
// certificates section.
func sshKRLFixture(version uint64) []byte {
	var out []byte
	out = append(out, sshKRLMagic...)
	out = binary.BigEndian.AppendUint32(out, 1)
	out = binary.BigEndian.AppendUint64(out, version)
	out = binary.BigEndian.AppendUint64(out, 0)
	out = binary.BigEndian.AppendUint64(out, 0)
	out = appendSSHString(out, nil)
	out = appendSSHString(out, []byte("test"))
	out = append(out, 1)
	return appendSSHString(out, appendSSHString(appendSSHString(nil, nil), nil))
}

func sshKRLCA(t *testing.T) (DigestSigner, []byte) {
	t.Helper()
	ca, err := GenerateLockedKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ca.Destroy)
	public, err := SSHPublicKeyFromSigner(ca)
	if err != nil {
		t.Fatal(err)
	}
	return ca, public
}

func TestSignedSSHKRLNamesItsSignerAndKeepsItsContent(t *testing.T) {
	ca, public := sshKRLCA(t)
	other, otherPublic := sshKRLCA(t)
	_ = other
	list := sshKRLFixture(9)
	signed, err := SignSSHKRL(ca, list)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(signed, list) || len(signed) <= len(list) {
		t.Fatal("the signature must follow the list unchanged")
	}
	if !bytes.Equal(SSHKRLContent(signed), list) {
		t.Fatal("the content of a signed list is the list")
	}
	parsed, _, _, _, _ := ssh.ParseAuthorizedKey(public)
	fingerprint, err := VerifySSHKRL(signed, public)
	if err != nil || fingerprint != ssh.FingerprintSHA256(parsed) {
		t.Fatalf("verify: %q %v", fingerprint, err)
	}
	if _, err := VerifySSHKRL(signed, otherPublic); !errors.Is(err, ErrSSHKRLSignature) {
		t.Fatalf("a list signed by another key must be refused: %v", err)
	}
	if _, err := VerifySSHKRL(list, public); !errors.Is(err, ErrSSHKRLSignature) {
		t.Fatalf("an unsigned list must be refused: %v", err)
	}
	// One changed byte of the list, even its version, breaks the signature.
	tampered := append([]byte(nil), signed...)
	tampered[8+4+7] ^= 1
	if _, err := VerifySSHKRL(tampered, public); !errors.Is(err, ErrSSHKRLSignature) {
		t.Fatalf("a changed list must be refused: %v", err)
	}
	// A list cut inside its signature is refused, not read as unsigned.
	if _, err := VerifySSHKRL(signed[:len(signed)-3], public); err == nil {
		t.Fatal("a cut signature was accepted")
	}
	if _, err := SignSSHKRL(ca, signed); err == nil {
		t.Fatal("a signed list was signed again")
	}
}

func TestSSHKRLWithASectionAfterASignatureIsRefused(t *testing.T) {
	ca, public := sshKRLCA(t)
	signed, err := SignSSHKRL(ca, sshKRLFixture(1))
	if err != nil {
		t.Fatal(err)
	}
	extra := append(append([]byte(nil), signed...), 2)
	extra = appendSSHString(extra, nil)
	if _, err := VerifySSHKRL(extra, public); err == nil {
		t.Fatal("a section after the signature was accepted")
	}
}
