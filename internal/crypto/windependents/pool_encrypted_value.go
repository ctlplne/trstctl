// SPDX-License-Identifier: BUSL-1.1

package windependents

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"unicode/utf16"
	"unicode/utf8"
)

// persistedIISPasswordShape reports only structural markers from a private
// native readback. It never formats or retains any part of the credential.
func persistedIISPasswordShape(raw []byte, provider string) string {
	if len(raw) < 2 || len(raw)%2 != 0 {
		return "invalid UTF-16 readback"
	}
	value := raw[:len(raw)-2]
	return fmt.Sprintf("encrypted_prefix=%t encrypted_suffix=%t provider_prefix=%t terminator=%t",
		bytes.HasPrefix(value, iisUTF16Bytes("[enc:")),
		bytes.HasSuffix(value, iisUTF16Bytes(":enc]")),
		bytes.HasPrefix(value, iisUTF16Bytes("[enc:"+provider+":")),
		bytes.Equal(raw[len(raw)-2:], []byte{0, 0}))
}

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

// IIS can return no explicit provider metadata while StringValue still names
// the provider that protected the persisted password. Read only that public
// prefix; never decode the ciphertext into a Go string.
func persistedIISPasswordProvider(raw []byte) (string, bool) {
	prefix := iisUTF16Bytes("[enc:")
	suffix := iisUTF16Bytes(":enc]")
	if len(raw)%2 != 0 || !bytes.HasPrefix(raw, prefix) || !bytes.HasSuffix(raw, suffix) {
		return "", false
	}
	name := make([]byte, 0, 128)
	for offset := len(prefix); offset+1 < len(raw)-len(suffix); offset += 2 {
		if raw[offset+1] != 0 {
			return "", false
		}
		if raw[offset] == ':' {
			provider := string(name)
			return provider, persistedIISPasswordProtected(raw, provider)
		}
		ch := raw[offset]
		valid := ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '-' || ch == '.'
		if len(name) == 128 || !valid {
			return "", false
		}
		name = append(name, ch)
	}
	return "", false
}

func iisUTF16Bytes(text string) []byte {
	units := utf16.Encode([]rune(text))
	raw := make([]byte, len(units)*2)
	for i, unit := range units {
		binary.LittleEndian.PutUint16(raw[i*2:], unit)
	}
	return raw
}
