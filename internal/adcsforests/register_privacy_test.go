// SPDX-License-Identifier: BUSL-1.1

package adcsforests

import (
	"testing"
	"trstctl.com/trstctl/internal/events"
)

// Historical protected payloads are bound to these digests. A field, shape
// or rule change needs a new event, even if an ordinary JSON read succeeds.
func TestExistingPrivacyDigests(t *testing.T) {
	for name, want := range map[string]string{
		"adcs.forest.read_page":           "fd2a14ced68333f4e0be73f3a6bba48dfaf7b6cb13139c99582a11e78b0ea6fe",
		"adcs.forest.read_queued":         "c2f81197d5a9c0681349ddc61f7de330c3df3ec48c35ef9aebfbb369c9756925",
		"adcs.forest.removed":             "58edeff9be9d62bec26264a02568f54e6f5eef95d640742a540ce48c5a9ecb2a",
		"adcs.forest.saved":               "1b5c12b3bbde737c64bd57e2b285abd55926c0e1319c7a662641a831d15b7ee3",
		"adcs.program.authority_retired":  "a17a8b9ce7c0a8df449c1c24b34e2820e65bc1b3c7180cb99f721f1b26b0586b",
		"adcs.program.exception_accepted": "ac9e144074330d417aa161b64d9314ad6e4f6a19280cefc57ba194fd9c992886",
		"adcs.program.group_decided":      "3463ceb128f55b58f1c15b8befdac0ff6e5ff420ef7d8da27d3cebe6d0e650d0",
		"adcs.program.group_outcome":      "aa15f1aef9b1140f0d95b7550b55e56d15169b97b3210777008e455830d5c112",
		"adcs.program.group_starting":     "e441b7ccb191c4693fe99748962dd7aa386d9ddf3baf9e0f996e8c967db58e4b",
		"adcs.program.removed":            "29643657d705d97a0945b9beb3cbb8049003979fe57fedb281585a6be80738a4",
		"adcs.program.saved":              "77b50a7ef200b9bd1cbef1fa855ad634eec92d2d5fb55ea36923eb6b175f2f52",
	} {
		if got, err := events.PrivacyEventPolicyDigest(name, 1); err != nil || got != want {
			t.Errorf("%s v1 policy digest %q, want %q: %v", name, got, want, err)
		}
	}
}
