// SPDX-License-Identifier: BUSL-1.1

package offline

import (
	"testing"
	"time"
)

func TestN0118FenceDigestIgnoresUnsignedAndMalleableFields(t *testing.T) {
	base := Bundle{Version: 1, RequestID: "r1", Subject: "s", CertDER: []byte{1, 2, 3}, Reason: "x",
		Approvals: []string{"b", "a"}, IssuedAt: time.Date(2026, 12, 1, 5, 0, 0, 0, time.UTC), Signature: []byte{9, 9}}
	want, err := FenceDigest(base)
	if err != nil {
		t.Fatal(err)
	}
	variant := base
	variant.Version = 0
	variant.Signature = []byte{7, 7, 7}
	variant.Approvals = []string{"a", "b"}
	variant.IssuedAt = base.IssuedAt.In(time.FixedZone("x", 5*3600)).Add(400 * time.Millisecond)
	variant.OfflineRequest = &OfflineRequest{ID: "ignored"}
	if got, err := FenceDigest(variant); err != nil || got != want {
		t.Fatalf("variant digest %q err=%v, want %q", got, err, want)
	}
	changed := base
	changed.Reason = "y"
	if got, _ := FenceDigest(changed); got == want {
		t.Fatal("a signed field did not change the digest")
	}
}
