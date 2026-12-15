// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzSecretInventoryPosition(f *testing.F) {
	for _, name := range []string{"app/db ", "領域/鍵", "x_y%/key", "", "bad\x00name", "bad\xff"} {
		f.Add(encodeCursor("inventory:" + name))
	}
	f.Add("!")
	f.Add(encodeCursor("inventory:ok") + "\n")
	f.Add(encodeCursor("other:row"))
	f.Fuzz(func(t *testing.T, position string) {
		name, ok := secretInventoryPosition(position)
		if !ok {
			return
		}
		if name == "" || !utf8.ValidString(name) || strings.ContainsRune(name, 0) || len(position) > 8192 || encodeCursor("inventory:"+name) != position {
			t.Fatal("accepted an invalid or non-canonical inventory position")
		}
	})
}

func TestSecretInventoryPositionPreservesName(t *testing.T) {
	for _, name := range []string{"app/db ", "領域/鍵", "x_y%/key", "a:b"} {
		if got, ok := secretInventoryPosition(encodeCursor("inventory:" + name)); !ok || got != name {
			t.Fatal("inventory name changed")
		}
	}
	for _, end := range []string{"", "\x00", "\xff", strings.Repeat("x", 8192)} {
		if _, ok := secretInventoryPosition(encodeCursor("inventory:" + end)); ok {
			t.Fatal("invalid position accepted")
		}
	}
}
