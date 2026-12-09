// SPDX-License-Identifier: BUSL-1.1

package keybackup

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/secretfile"
)

// Generated independently with Python hashlib.pbkdf2_hmac, RFC 3394
// aes_key_wrap and AESGCM. The artificial key is the byte sequence 0..31.
const fixture = "eyJ0eXAiOiJ0cnN0Y3RsLWRlcGxveW1lbnQta2VrLXYxK2p3ZSIsImFsZyI6IlBCRVMyLUhTNTEyK0EyNTZLVyIsImVuYyI6IkEyNTZHQ00iLCJwMmMiOjIyMDAwMCwicDJzIjoiQUFFQ0F3UUZCZ2NJQ1FvTERBME9EdyJ9.tZ300PL743TOSiR6TkrCsVKXQPnVj2RY899OJ3WNX9MVrSrRwscqDQ.AAECAwQFBgcICQoL.XFNfpE4w7eu08MPNKn5QMwNh-3d-BLAGPBTJoaec1Yc.ZIZPCfwS_QI2Dn2uE-yUTg"

func TestRestoreIndependentCompactJWE(t *testing.T) {
	dir := t.TempDir()
	kit := filepath.Join(dir, "fixture.jwe")
	if err := secretfile.Create(kit, []byte(fixture)); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "recovered")
	if err := Restore(kit, key, []byte("interoperability fixture only")); err != nil {
		t.Fatal(err)
	}
	got, err := secretfile.LoadBounded(key, keySize)
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Wipe(got)
	if len(got) != keySize {
		t.Fatal("unexpected recovered length")
	}
	for i, b := range got {
		if b != byte(i) {
			t.Fatal("independent vector did not recover original key")
		}
	}
}

func TestInvalidKitPreservesDestination(t *testing.T) {
	parts := bytes.Split([]byte(fixture), []byte("."))
	headerJSON, err := base64.RawURLEncoding.DecodeString(string(parts[0]))
	if err != nil {
		t.Fatal(err)
	}
	alter := func(field string, value any) []byte {
		t.Helper()
		var fields map[string]any
		if err := json.Unmarshal(headerJSON, &fields); err != nil {
			t.Fatal(err)
		}
		fields[field] = value
		raw, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return bytes.Join(append([][]byte{[]byte(base64.RawURLEncoding.EncodeToString(raw))}, parts[1:]...), []byte("."))
	}
	damaged := []byte(fixture)
	tag := bytes.LastIndexByte(damaged, '.') + 1
	damaged[tag] = 'A'
	if damaged[tag] == fixture[tag] {
		damaged[tag] = 'B'
	}
	cases := map[string][]byte{
		"invalid JSON":         []byte("{}"),
		"extra segment":        []byte(fixture + "."),
		"unrecognized purpose": alter("typ", "different-key-type"),
		"compressed content":   alter("zip", "DEF"),
		"unknown header":       alter("other", true),
		"lower work factor":    alter("p2c", 1),
		"higher work factor":   alter("p2c", 220001),
		"bad tag":              damaged,
		"oversized file":       bytes.Repeat([]byte("x"), maxKitBytes+1),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			kit, destination := filepath.Join(dir, "kit"), filepath.Join(dir, "recovered")
			if err := secretfile.Create(kit, raw); err != nil {
				t.Fatal(err)
			}
			if err := Restore(kit, destination, []byte("interoperability fixture only")); err == nil {
				t.Fatal("invalid kit restored")
			}
			if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("invalid kit touched destination")
			}
		})
	}
}

func FuzzValidateKit(f *testing.F) {
	f.Add([]byte(fixture))
	f.Add([]byte("a.b.c.d.e"))
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		err := validateKit(raw)
		if len(raw) > maxKitBytes && err == nil {
			t.Fatal("accepted a kit above the input bound")
		}
	})
}
