// SPDX-License-Identifier: BUSL-1.1

package crypto

import "encoding/binary"

// PermuteBits is the width of the numbers Permute52 scrambles.
const PermuteBits = 52

const permuteHalf = 1<<26 - 1

// Permute52 is a keyed, reversible scrambling of the numbers below 2^52: every
// number maps to exactly one other, and without the key the output says
// nothing about the input, its neighbors or how many numbers came before it.
// It is a balanced Feistel network of eight HMAC-SHA256 rounds over two 26-bit
// halves. tweak separates uses of one key (a tenant, a kind of number). With
// invert set it undoes itself. A number of 2^52 or more is out of range and
// reported as such. The width is 52 bits so a result is exact as a JSON number
// in every client.
func Permute52(key, tweak []byte, n uint64, invert bool) (uint64, bool) {
	if n >= 1<<PermuteBits || len(key) == 0 {
		return 0, false
	}
	left, right := uint32(n>>26), uint32(n&permuteHalf) // #nosec G115 -- both halves are masked to 26 bits (CWE-190)
	const rounds = 8
	for i := 0; i < rounds; i++ {
		round := i
		if invert {
			round = rounds - 1 - i
			left, right = right, left
		}
		message := make([]byte, 0, len(tweak)+16)
		message = append(message, "trstctl.permute52.v1\x00"...)
		message = append(message, byte(round))
		message = binary.BigEndian.AppendUint32(message, right)
		message = append(message, tweak...)
		f := binary.BigEndian.Uint32(HMACSHA256(key, message)[:4]) & permuteHalf
		left, right = right, left^f
		if invert {
			left, right = right, left
		}
	}
	return uint64(left)<<26 | uint64(right), true
}
