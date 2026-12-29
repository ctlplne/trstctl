// SPDX-License-Identifier: BUSL-1.1

package audit

import (
	"context"
	"errors"
	"math/rand/v2"
	"testing"
)

func TestWarmReadsAPartAtATimeAndAQuestionGoesOnFromThere(t *testing.T) {
	log, w := openCompare(t)
	appendCompare(t, log, rand.New(rand.NewPCG(5, 6)), 0, 200) // #nosec G404 -- repeatable test data, not a security decision (CWE-338)
	s := NewService(log, nil, WithCheckpoints(w), WithPrivacyErasures(w))
	s.history.chunk = 8
	remembered := func() int { return s.history.slot(compareA).remembered() }
	part := func(ctx context.Context) error {
		_, err := s.rememberSome(ctx, compareA, 1)
		return err
	}
	for turn := 1; turn <= 2; turn++ {
		if err := log.WithHistoryRead(t.Context(), part); !errors.Is(err, errMoreHistory) || remembered() != 8*turn {
			t.Fatalf("turn %d: %v, %d entries remembered", turn, err, remembered())
		}
	}
	assertSameAnswer(t, s, Query{TenantID: compareA, Limit: 5, Latest: true}, "in the middle of a warm-up")
	all := remembered()
	if all <= 16 {
		t.Fatalf("the question left %d entries remembered", all)
	}

	fresh := NewService(log, nil, WithCheckpoints(w), WithPrivacyErasures(w))
	fresh.history.chunk = 8
	if err := fresh.Warm(t.Context(), compareA); err != nil || fresh.history.slot(compareA).remembered() != all {
		t.Fatalf("warm-up: %v, %d of %d entries", err, fresh.history.slot(compareA).remembered(), all)
	}
	assertSameAnswer(t, fresh, Query{TenantID: compareA, Contains: "svc"}, "after a warm-up")
}

func TestAHistoryOverTheBoundIsRefusedAndNotKept(t *testing.T) {
	log, w := openCompare(t)
	appendCompare(t, log, rand.New(rand.NewPCG(8, 9)), 0, 120) // #nosec G404 -- repeatable test data, not a security decision (CWE-338)
	s := NewService(log, nil, WithCheckpoints(w), WithPrivacyErasures(w))
	s.history.chunk, s.history.most = 8, 10
	if _, err := s.Search(t.Context(), Query{TenantID: compareA, Limit: 5, Latest: true}); !errors.Is(err, ErrHistoryTooLong) {
		t.Fatalf("a history over the bound: %v", err)
	}
	if err := s.Warm(t.Context(), compareA); !errors.Is(err, ErrHistoryTooLong) {
		t.Fatalf("its warm-up: %v", err)
	}
	if n := s.history.slot(compareA).remembered(); n != 0 {
		t.Fatalf("%d entries are kept", n)
	}
	s.history.most = rememberedEntriesBound()
	assertSameAnswer(t, s, Query{TenantID: compareA, Limit: 5, Latest: true}, "with more memory")
}
