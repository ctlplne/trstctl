// SPDX-License-Identifier: BUSL-1.1

package privacyref

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

const testTenant = "11111111-1111-4111-8111-111111111111"

func fixedKey(b byte) Key { return Key{Secret: bytes.Repeat([]byte{b}, KeySize)} }

// TestN0220AReferenceDoesNotConfirmAGuessWithoutTheKey is the finding's
// attacker: they hold a reference and the tenant ID and hash candidate
// subjects. The unkeyed digest no longer matches, and a second deployment's
// key gives a different reference for the same subject.
func TestN0220AReferenceDoesNotConfirmAGuessWithoutTheKey(t *testing.T) {
	const subject = "alice@example.com"
	r := NewRegistry()
	r.Strict()
	r.RegisterLoader(func(string) (Key, error) { return fixedKey(1), nil })
	ref := r.subjectRef(testTenant, subject)
	if len(ref) != 64 || strings.ToLower(ref) != ref {
		t.Fatalf("reference %q is not 64 lower-case hex characters", ref)
	}
	if ref == LegacySubjectRef(testTenant, subject) || ref == crypto.SHA256Hex([]byte(testTenant+"\x00"+subject)) {
		t.Fatal("the reference is still the unkeyed digest an attacker can recompute")
	}
	if ref != r.subjectRef(testTenant, subject) {
		t.Fatal("the reference is not deterministic")
	}
	other := NewRegistry()
	other.Strict()
	other.RegisterLoader(func(string) (Key, error) { return fixedKey(2), nil })
	if other.subjectRef(testTenant, subject) == ref {
		t.Fatal("two different keys gave one reference")
	}
	if Placeholder(ref) != "erased:"+ref[:12] {
		t.Fatalf("placeholder = %q", Placeholder(ref))
	}
	// A different purpose under the same key is a different digest.
	if r.keyedDigest(testTenant, "other-purpose\x00", subject, nil) == ref {
		t.Fatal("two purposes share one digest")
	}
}

func TestN0220ALegacyTenantKeepsItsStoredReferences(t *testing.T) {
	r := NewRegistry()
	r.Strict()
	r.RegisterLoader(func(string) (Key, error) { return Key{Legacy: true}, nil })
	if got := r.subjectRef(testTenant, "bob"); got != LegacySubjectRef(testTenant, "bob") {
		t.Fatalf("legacy tenant reference = %s, want the unkeyed digest its rows already hold", got)
	}
	if got := r.keyedDigest(testTenant, "d\x00", "v", func() string { return "legacy-value" }); got != "legacy-value" {
		t.Fatalf("legacy keyed digest = %q", got)
	}
}

func TestN0220ServedModeNeedsADurableKey(t *testing.T) {
	mustPanic := func(name string, r *Registry) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatalf("%s: a reference was computed without a durable key", name)
			}
		}()
		r.subjectRef(testTenant, "carol")
	}
	none := NewRegistry()
	none.Strict()
	mustPanic("no loader", none)

	failing := NewRegistry()
	failing.Strict()
	failing.RegisterLoader(func(string) (Key, error) { return Key{}, errors.New("database unavailable") })
	mustPanic("failing loader", failing)

	short := NewRegistry()
	short.Strict()
	short.RegisterLoader(func(string) (Key, error) { return Key{Secret: []byte("short")}, nil })
	mustPanic("malformed key", short)
}

func TestN0220ServedModeRefreshesAndSurvivesAnOutage(t *testing.T) {
	r := NewRegistry()
	r.Strict()
	now := time.Unix(1_800_000_000, 0)
	r.now = func() time.Time { return now }
	current, fail, loads := byte(1), false, 0
	unregister := r.RegisterLoader(func(string) (Key, error) {
		loads++
		if fail {
			return Key{}, errors.New("database unavailable")
		}
		return fixedKey(current), nil
	})
	first := r.subjectRef(testTenant, "dave")
	if r.subjectRef(testTenant, "dave") != first || loads != 1 {
		t.Fatalf("a fresh key was read again: loads=%d", loads)
	}
	// The tenant was offboarded and registered again with a new key; this
	// replica did not see it and picks the new key up after the window.
	current = 2
	now = now.Add(refreshAfter + time.Second)
	second := r.subjectRef(testTenant, "dave")
	if second == first || loads != 2 {
		t.Fatalf("the key was not re-read after the refresh window: loads=%d", loads)
	}
	// An outage after the window keeps the last key instead of failing.
	fail = true
	now = now.Add(refreshAfter + time.Second)
	if r.subjectRef(testTenant, "dave") != second {
		t.Fatal("an outage changed the reference")
	}
	// Forget drops the key: with the database back, the next read loads again.
	fail, current = false, 3
	r.Forget(testTenant)
	if r.subjectRef(testTenant, "dave") == second {
		t.Fatal("Forget kept the old key")
	}
	unregister()
}

func TestN0220OutsideServedModeAKeyLastsForTheProcess(t *testing.T) {
	r := NewRegistry()
	a := r.subjectRef(testTenant, "erin")
	if a == LegacySubjectRef(testTenant, "erin") {
		t.Fatal("a process key gave the unkeyed digest")
	}
	// A loader that appears later (a second database reusing the tenant ID)
	// does not change a key the process already acts on, nor does Forget.
	r.RegisterLoader(func(string) (Key, error) { return fixedKey(9), nil })
	r.Forget(testTenant)
	if r.subjectRef(testTenant, "erin") != a {
		t.Fatal("the process key changed under a test")
	}
	// A tenant first seen with a loader present takes the loader's key.
	const other = "22222222-2222-4222-8222-222222222222"
	want := NewRegistry()
	want.RegisterLoader(func(string) (Key, error) { return fixedKey(9), nil })
	if r.subjectRef(other, "erin") != want.subjectRef(other, "erin") {
		t.Fatal("a registered loader was not used for a new tenant")
	}
}
