// SPDX-License-Identifier: BUSL-1.1

package crypto_test

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

func TestVerifyArgon2idRefusesOutOfRangeStoredParametersAndEmptyDigests(t *testing.T) {
	good, err := crypto.HashArgon2id([]byte("a long enough passphrase"), crypto.Argon2idParams{MemoryKiB: 64, Iterations: 1, Parallelism: 1})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := crypto.VerifyArgon2id(good, []byte("a long enough passphrase")); err != nil || !ok {
		t.Fatalf("own hash: %v %v", ok, err)
	}
	if ok, _ := crypto.VerifyArgon2id(good, []byte("another")); ok {
		t.Fatal("wrong passphrase verified")
	}
	parts := strings.Split(string(good), "$") // "", argon2id, v=19, m=,t=,p=, salt, digest
	with := func(params, salt, digest string) []byte {
		p := append([]string(nil), parts...)
		if params != "" {
			p[3] = params
		}
		if salt != "-" {
			p[4] = salt
		}
		if digest != "-" {
			p[5] = digest
		}
		return []byte(strings.Join(p, "$"))
	}
	for name, h := range map[string][]byte{
		"memory over the bound":     with("m=4194304,t=1,p=1", "-", "-"),
		"iterations over the bound": with("m=64,t=1000,p=1", "-", "-"),
		"empty digest":              with("", "-", ""),
		"short digest":              with("", "-", "AAAA"),
		"short salt":                with("", "AAAA", "-"),
		"empty":                     nil,
		"junk":                      []byte("$argon2id$"),
	} {
		if ok, err := crypto.VerifyArgon2id(h, []byte("")); ok || err == nil {
			t.Errorf("%s: ok=%v err=%v, want a refusal", name, ok, err)
		}
		if ok, err := crypto.VerifyArgon2id(h, []byte("a long enough passphrase")); ok || err == nil {
			t.Errorf("%s with a real passphrase: ok=%v err=%v", name, ok, err)
		}
	}
}
