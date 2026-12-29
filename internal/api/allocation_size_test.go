// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestWipedBufferGrowthCopiesBeforeWipe(t *testing.T) {
	old := []byte{1, 2, 3, 4}
	buf := wipedBuffer{b: old}
	defer buf.wipe()
	if n, err := buf.Write(old[1:]); n != 3 || err != nil {
		t.Fatalf("write returned %d, %v", n, err)
	}
	if !bytes.Equal(buf.Bytes(), []byte{1, 2, 3, 4, 2, 3, 4}) || !bytes.Equal(old, make([]byte, len(old))) {
		t.Fatal("growing a response must copy overlapping input and wipe the replaced buffer")
	}
}

func TestMachineLoginBindingFramesAndWipesEveryPart(t *testing.T) {
	for _, replaces := range []string{"", "old-session"} {
		credential := []byte{0, 1, 0xff}
		parts := [][]byte{[]byte("tenant"), []byte("method"), credential, []byte("preview")}
		if replaces != "" {
			parts = append(parts, []byte(replaces))
		}
		var retained []byte
		a := &API{secrets: &secretsService{be: SecretsBackend{
			CommandMAC: func(domain, material []byte) ([]byte, error) {
				retained = material
				if !bytes.Equal(domain, []byte(machineLoginIdempotencyDomain)) {
					t.Fatal("wrong binding domain")
				}
				for _, part := range parts {
					if len(material) < 8+len(part) || binary.BigEndian.Uint64(material) != uint64(len(part)) || !bytes.Equal(material[8:8+len(part)], part) {
						t.Fatal("incorrect login field or length")
					}
					material = material[8+len(part):]
				}
				if len(material) != 0 {
					t.Fatal("trailing bytes in login binding")
				}
				return make([]byte, 32), nil
			},
		}}}
		if _, err := a.machineLoginIdempotencyBinding("tenant", "method", credential, "preview", replaces); err != nil {
			t.Fatal(err)
		}
		if len(retained) == 0 || !bytes.Equal(retained, make([]byte, len(retained))) {
			t.Fatal("login material was not wiped")
		}
		if !bytes.Equal(credential, []byte{0, 1, 0xff}) {
			t.Fatal("binding altered the caller's credential")
		}
	}
}
