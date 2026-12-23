// SPDX-License-Identifier: BUSL-1.1

package store

import "strings"

// DisplaySerial writes a stored certificate serial the way openssl prints it:
// lower-case hex in whole bytes. The store keeps the number without its
// leading zeros, so a serial whose first byte starts with a zero digit needs one
// zero back. Anything that is not plain hex comes back unchanged.
func DisplaySerial(serial string) string {
	if len(serial)%2 == 0 {
		return serial
	}
	for _, r := range serial {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
			return serial
		}
	}
	return strings.ToLower("0" + serial)
}
