// SPDX-License-Identifier: BUSL-1.1

package synctarget

import "testing"

func TestN0282EveryTargetRejectsDotSegmentKeys(t *testing.T) {
	for _, typ := range Types() {
		target, _ := Lookup(typ)
		for _, key := range []string{".", ".."} {
			if err := target.ValidKey(key); err == nil {
				t.Errorf("%s accepted dot-segment key %q", typ, key)
			}
		}
	}
}
