// SPDX-License-Identifier: BUSL-1.1

package rfc2136_test

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/dns/rfc2136"
)

func TestTSIGSecretIsReadAsBase64WhenItIsBase64(t *testing.T) {
	printed := []byte(base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")) + "\n")
	key, base64Form := rfc2136.TSIGKey(printed)
	if !base64Form || string(key) != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("key %q base64 %t", key, base64Form)
	}
	if got := rfc2136.DescribeTSIGKey(printed); !strings.Contains(got, "base64: a 32-byte key") {
		t.Fatalf("description %q", got)
	}
	plain := []byte("not base64!")
	if key, base64Form := rfc2136.TSIGKey(plain); base64Form || string(key) != "not base64!" {
		t.Fatalf("key %q base64 %t", key, base64Form)
	}
}

func TestHalfATSIGCredentialNeverSendsAnUnsignedUpdate(t *testing.T) {
	sent := 0
	exchange := rfc2136.WithExchange(rfc2136.ExchangeFunc(func(context.Context, []byte) ([]byte, error) {
		sent++
		return nil, nil
	}))
	for _, credentials := range []rfc2136.Credentials{{KeyName: "update-key."}, {Secret: []byte("c2VjcmV0")}} {
		err := rfc2136.New("127.0.0.1:53", "example.test", credentials, exchange).PresentTXT(context.Background(), "_acme-challenge.example.test", "v")
		if err == nil || !strings.Contains(err.Error(), "tsig_") {
			t.Fatalf("credentials %+v: %v", credentials.KeyName, err)
		}
	}
	if sent != 0 {
		t.Fatalf("%d updates left the host", sent)
	}
}
