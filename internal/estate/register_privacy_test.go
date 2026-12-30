// SPDX-License-Identifier: BUSL-1.1

package estate

import (
	"testing"
	"trstctl.com/trstctl/internal/events"
)

// Historical protected payloads are bound to these digests. A field, shape
// or rule change needs a new event, even if an ordinary JSON read succeeds.
func TestExistingPrivacyDigests(t *testing.T) {
	for name, want := range map[string]string{
		"estate.collect.failed":          "b20c9654fa300b09ac85944d0f0df11919c475ecfb7b669cc35012246f2a342a",
		"estate.collect.requested":       "edd3c4d9cf4852bd6bcb68cb24fcf79ef4aa0a15b8bcc631975d314f5ebdf6d7",
		"estate.conflict.decided":        "1128c8c361da8ba63b9697cdd9c33679f278e46136a01deb6f76b51c46511d0a",
		"estate.import.chunk":            "caabb8e8964224cf8b8ce7b4bafc1d9f9b362a52fe157e53c1384ed6742b7cbb",
		"estate.import.completed":        "6d1f8f5350df2899652ce0c6e572b186c1283fa499b827e5ec0a71bc8bf8fb49",
		"estate.import.started":          "fe2f32c18ee31df1c6195cea106f6121fc8c94bf1e9b718d459fe2727170eea8",
		"estate.installation.registered": "0c991ac4111c33e364ce51a8dcf5d90c17d1e0b8369a61c9001433c0bc1ccbf2",
		"estate.installation.removed":    "51d9cf9eed3a78b188a5ecd30a5cad2d4791a674568b6bf28dfa8e6d519e9014",
		"estate.share.allowed":           "c1343c9803b96f9b9da0cd56e4acb89daaaf7e780ca2dd68164bcc1096745c0c",
		"estate.share.confirmed":         "406334a1f7087d77e3a8af3737d0589672b1061f6c959086d0c1a98d9f1ccb27",
		"estate.share.ended":             "3dec76486217ec8a6350c5fb4455ed70ac71e657ba6f7b6bfb7be05baf4d9de0",
		"estate.share.fetched":           "b2159262d59c0c793dded594fed2dc441ce2dd62adda42aac8f28c9a36cc72b9",
		"estate.viewer.set":              "6c0e15aa5a1abc8d4d8784f2802773d31fefffff89976d261c3d9ce72063b2a1",
	} {
		if got, err := events.PrivacyEventPolicyDigest(name, 1); err != nil || got != want {
			t.Errorf("%s v1 policy digest %q, want %q: %v", name, got, want, err)
		}
	}
}
