// SPDX-License-Identifier: BUSL-1.1

package secrettext

// AppendFormPair escapes a form field without materializing a secret string.
// The caller owns and wipes the returned slice.
func AppendFormPair(dst []byte, key string, value []byte) []byte {
	if len(dst) > 0 {
		dst = append(dst, '&')
	}
	dst = appendFormEncoded(dst, []byte(key))
	dst = append(dst, '=')
	return appendFormEncoded(dst, value)
}

func appendFormEncoded(dst, value []byte) []byte {
	const hex = "0123456789ABCDEF"
	for _, b := range value {
		switch {
		case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9', b == '-', b == '_', b == '.', b == '~':
			dst = append(dst, b)
		case b == ' ':
			dst = append(dst, '+')
		default:
			dst = append(dst, '%', hex[b>>4], hex[b&0x0f])
		}
	}
	return dst
}
