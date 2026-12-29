// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"testing"
	"time"
)

// shownSigner records, for each signature, whether the signer was shown the
// content its digest covers.
type shownSigner struct {
	*LockedSigner
	shown  [][]byte
	blind  int
	others int
}

func (s *shownSigner) SignDigest(digest []byte, opts SignOptions) ([]byte, error) {
	s.blind++
	return s.LockedSigner.SignDigest(digest, opts)
}

func (s *shownSigner) SignDigestOfMessage(message, digest []byte, opts SignOptions) ([]byte, error) {
	if want, err := Digest(opts.Hash, message); err != nil || !bytes.Equal(want, digest) {
		s.others++
	}
	s.shown = append(s.shown, append([]byte(nil), message...))
	return s.LockedSigner.SignDigest(digest, opts)
}

func newShownSigner(t *testing.T) *shownSigner {
	t.Helper()
	key, err := GenerateLockedKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	return &shownSigner{LockedSigner: key}
}

// An approval authority can only judge what it is shown, so every signature a
// CA or token key is asked for carries the content to be signed.
func TestPrivilegedSignaturesShowTheirContent(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	cases := map[string]func(*shownSigner) error{
		"token": func(s *shownSigner) error {
			_, err := SignJWT(s, "kid", map[string]any{"sub": "spiffe://example.org/a"})
			return err
		},
		"status answer": func(s *shownSigner) error {
			ca, err := SelfSignedCACert(s.LockedSigner, "Content CA", 24*time.Hour)
			if err != nil {
				return err
			}
			der, err := SignOCSPResponse(ca, s, OCSPGood, "0a", now, now.Add(time.Hour), time.Time{}, 0)
			if err != nil {
				return err
			}
			_, err = ParseOCSPResponse(der, ca)
			return err
		},
		"SSH certificate": func(s *shownSigner) error {
			_, public, err := GenerateSSHClientKey("subject")
			if err != nil {
				return err
			}
			_, err = SignSSHCertificate(s, SSHCertParams{SubjectPublicKey: public, KeyID: "k", Principals: []string{"deploy"},
				CertType: SSHUserCert, ValidAfter: now, ValidBefore: now.Add(time.Hour)})
			return err
		},
		"SSH revocation list": func(s *shownSigner) error {
			list := append([]byte("SSHKRL\n\x00\x00\x00\x00\x01"), make([]byte, 3*8+2*4)...)
			_, err := SignSSHKRL(s, list)
			return err
		},
	}
	for name, sign := range cases {
		t.Run(name, func(t *testing.T) {
			s := newShownSigner(t)
			if err := sign(s); err != nil {
				t.Fatal(err)
			}
			if s.blind != 0 || s.others != 0 || len(s.shown) != 1 {
				t.Fatalf("signatures without content = %d, content not matching the digest = %d, shown = %d; want 0, 0, 1", s.blind, s.others, len(s.shown))
			}
		})
	}
}
