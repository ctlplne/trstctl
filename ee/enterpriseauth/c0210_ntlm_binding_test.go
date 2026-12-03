// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"encoding/base64"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// C0210: with the console's certificate configured, the sign-in must carry
// that certificate's TLS channel binding; a client that saw another
// certificate (a relaying host's) is refused. A machine account never signs
// in unless a mapping names it.
func TestNTLMBindingPolicyC0210(t *testing.T) {
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	der, err := crypto.SelfSignedCACert(key, "console.adlab.test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := crypto.NTLMChannelBinding(der)
	if err != nil || len(binding) != 16 {
		t.Fatalf("channel binding: %v %d", err, len(binding))
	}
	policy := ntlmBindingPolicy{ServiceNames: []string{ntlmTestService}, ChannelBinding: binding}
	decode := func(message string) []byte {
		raw, err := base64.StdEncoding.DecodeString(message)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	target := "HTTP/" + ntlmTestService
	if err := policy.admits(decode(ntlmAuthenticate("good", target, true, binding))); err != nil {
		t.Fatalf("a sign-in bound to this server and certificate was refused: %v", err)
	}
	if err := policy.admits(decode(ntlmAuthenticate("good", "http/CONSOLE.ADLAB.TEST:8443", true, binding))); err != nil {
		t.Fatalf("case and port must not matter: %v", err)
	}
	other := append([]byte(nil), binding...)
	other[0] ^= 0xff
	for name, message := range map[string]string{
		"another certificate": ntlmAuthenticate("good", target, true, other),
		"no channel binding":  ntlmAuthenticate("good", target, true, nil),
		"another server":      ntlmAuthenticate("good", "HTTP/files.adlab.test", true, binding),
		"lookalike":           ntlmAuthenticate("good", target+".attacker.example", true, binding),
	} {
		if err := policy.admits(decode(message)); err == nil {
			t.Fatalf("%s was admitted", name)
		}
	}
	if err := policy.admits([]byte(ntlmSignature + "\x03\x00\x00\x00short")); err == nil {
		t.Fatal("a truncated message was admitted")
	}
}
