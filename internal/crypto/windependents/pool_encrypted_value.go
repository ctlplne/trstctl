// SPDX-License-Identifier: BUSL-1.1

package windependents

import (
	"bytes"
	"encoding/binary"
	"unicode/utf16"
	"unicode/utf8"
)

// persistedIISPasswordProtected checks the encrypted form written to IIS
// configuration. The caller retains and wipes the native buffer containing it.
func persistedIISPasswordProtected(raw []byte, provider string) bool {
	if provider == "" || len(provider) > 128 || !utf8.ValidString(provider) ||
		bytes.ContainsAny([]byte(provider), ":]") || len(raw)%2 != 0 {
		return false
	}
	prefix := iisUTF16Bytes("[enc:" + provider + ":")
	suffix := iisUTF16Bytes(":enc]")
	return len(raw) > len(prefix)+len(suffix) &&
		bytes.HasPrefix(raw, prefix) && bytes.HasSuffix(raw, suffix)
}

func iisUTF16Bytes(text string) []byte {
	units := utf16.Encode([]rune(text))
	raw := make([]byte, len(units)*2)
	for i, unit := range units {
		binary.LittleEndian.PutUint16(raw[i*2:], unit)
	}
	return raw
}
