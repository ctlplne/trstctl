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

// persistedIISPasswordProvider reads only the provider name from IIS's
// protected on-disk form. The encrypted value remains in the caller's buffer.
func persistedIISPasswordProvider(raw []byte) (string, bool) {
	for _, provider := range []string{"IISWASOnlyAesProvider", "IISWASOnlyRsaProvider"} {
		if persistedIISPasswordProtected(raw, provider) {
			return provider, true
		}
	}
	return "", false
}

// IIS reports whether this particular attribute is protected separately from
// the schema's encryption requirement. Accept only the WAS providers for pool
// credentials after both the native value and provider have been read back.
func validatedIISProtection(provider string, protected bool) bool {
	if !protected {
		return false
	}
	return provider == "IISWASOnlyAesProvider" || provider == "IISWASOnlyRsaProvider"
}

func iisUTF16Bytes(text string) []byte {
	units := utf16.Encode([]rune(text))
	raw := make([]byte, len(units)*2)
	for i, unit := range units {
		binary.LittleEndian.PutUint16(raw[i*2:], unit)
	}
	return raw
}
