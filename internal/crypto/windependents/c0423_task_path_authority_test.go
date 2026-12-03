// SPDX-License-Identifier: BUSL-1.1

package windependents

import "testing"

// C0423: an unrepresentable task path no longer aborts the census when the
// task provably belongs to another account; every other case stays fail-closed.
func TestC0423UnrepresentableTaskPathIsSkippedOnlyForAnotherAccount(t *testing.T) {
	const selected, other = "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002"
	for name, tc := range map[string]struct {
		pathValid         bool
		account, selected string
		skip, fail        bool
	}{
		"valid path":                       {pathValid: true, account: other, selected: selected},
		"bad path, other account":          {account: other, selected: selected, skip: true},
		"bad path, selected account":       {account: selected, selected: selected, fail: true},
		"bad path, unread principal":       {account: "", selected: selected, fail: true},
		"bad path, exact-path read":        {account: other, selected: "", fail: true},
		"bad path, exact-path read no sid": {account: "", selected: "", fail: true},
	} {
		skip, err := taskPathAuthority(tc.pathValid, tc.account, tc.selected)
		if skip != tc.skip || (err != nil) != tc.fail {
			t.Errorf("%s: skip=%v err=%v, want skip=%v fail=%v", name, skip, err, tc.skip, tc.fail)
		}
	}
}
