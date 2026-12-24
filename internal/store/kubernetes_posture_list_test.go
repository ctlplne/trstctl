// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"

	"trstctl.com/trstctl/internal/store"
)

func TestKubernetesPostureListDigestAndDelta(t *testing.T) {
	a := store.KubernetesPostureResource{Namespace: "apps", Name: "a", UID: "uid-a", ResourceVersion: "1", State: "ready", Reason: "signed"}
	b := store.KubernetesPostureResource{Namespace: "apps", Name: "b", UID: "uid-b", ResourceVersion: "1", State: "ready", Reason: "signed"}
	c := store.KubernetesPostureResource{Namespace: "web", Name: "c", UID: "uid-c", ResourceVersion: "1", State: "pending", Reason: "awaiting_sign"}
	if store.KubernetesPostureListDigest([]store.KubernetesPostureResource{a, b, c}) != store.KubernetesPostureListDigest([]store.KubernetesPostureResource{c, a, b}) {
		t.Fatal("the digest of a list depends on its order")
	}
	if store.KubernetesPostureListDigest([]store.KubernetesPostureResource{a, b}) == store.KubernetesPostureListDigest([]store.KubernetesPostureResource{a, c}) {
		t.Fatal("different lists have one digest")
	}
	b2 := b
	b2.ResourceVersion = "2"
	got, ok := store.ApplyKubernetesPostureDelta([]store.KubernetesPostureResource{a, b}, store.KubernetesPostureDelta{
		BaseDigest: store.KubernetesPostureListDigest([]store.KubernetesPostureResource{a, b}),
		Changed:    []store.KubernetesPostureResource{b2, c}, Gone: []string{"uid-a"},
	})
	if !ok || len(got) != 2 || got[0] != b2 || got[1] != c {
		t.Fatalf("delta result = %+v, ok %v", got, ok)
	}
	if _, ok := store.ApplyKubernetesPostureDelta([]store.KubernetesPostureResource{a}, store.KubernetesPostureDelta{
		BaseDigest: store.KubernetesPostureListDigest([]store.KubernetesPostureResource{a, b}),
	}); ok {
		t.Fatal("a delta was applied to a list that is not the one it was made for")
	}
}
