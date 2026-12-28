// SPDX-License-Identifier: BUSL-1.1

package crypto

// KeyCopyInfoForTest lets a test play a sender that seals the wrong key.
func KeyCopyInfoForTest(place KeyCopyPlace, certificateSPKI []byte) []byte {
	info, err := keyCopyInfo(place, certificateSPKI)
	if err != nil {
		panic(err)
	}
	return info
}
