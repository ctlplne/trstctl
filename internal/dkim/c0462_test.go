// SPDX-License-Identifier: BUSL-1.1

package dkim

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// C0462: the verifier and the reply parser must see the same fields, and an
// extra unsigned From must not ride along.
func TestC0462SplitMessageRefusesBareLineEnds(t *testing.T) {
	for _, msg := range []string{
		"X-A: a\nFrom: victim@d\n\nbody\r\n\r\nrest",
		"X-A: a\rFrom: victim@d\r\n\r\nbody",
		"Bad\x01Name: v\r\n\r\nbody",
	} {
		if _, _, err := splitMessage([]byte(msg)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%q: want ErrMalformed, got %v", msg, err)
		}
	}
	if _, _, err := splitMessage([]byte("From: a@d\r\nSubject: s\r\n\r\nbody\nwith bare lf")); err != nil {
		t.Fatalf("a bare LF in the body is allowed: %v", err)
	}
}

func TestC0462VerifierRefusesUncoveredFromField(t *testing.T) {
	key, err := crypto.GenerateLockedKey(crypto.RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	msg := []byte("From: alice@c0462.test\r\nSubject: s\r\n\r\nhello\r\n")
	signed, err := Sign(msg, "c0462.test", "lab", []string{"From", "Subject"}, key, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	verifier := Verifier{Pinned: map[string]string{"lab._domainkey.c0462.test": "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(key.Public().DER)}}
	if err := verifier.VerifyDomain(context.Background(), signed, "c0462.test"); err != nil {
		t.Fatal(err)
	}
	forged := append([]byte("From: victim@c0462.test\r\n"), signed...)
	if err := verifier.VerifyDomain(context.Background(), forged, "c0462.test"); err == nil {
		t.Fatal("a message with an unsigned extra From verified")
	}
}
