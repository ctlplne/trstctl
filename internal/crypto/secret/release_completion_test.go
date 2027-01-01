// SPDX-License-Identifier: BUSL-1.1

package secret

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A nil embedded error preserves this fixture's hostile, opaque diagnostic.
// Calling Error on its zero value panics; cleanup must not inspect diagnostics.
type releaseCompletionDiagnostic struct{ error }

func TestPhysicalReleaseResultIsAuthoritativeForAllUnlockCombinations(t *testing.T) {
	unlockFailure, releaseFailure := errors.New("public unlock refusal"), errors.New("public release refusal")
	for _, item := range []struct {
		name            []byte
		unlock, release error
	}{{[]byte("both-success"), nil, nil}, {[]byte("unlock-failure-release-success"), unlockFailure, nil}, {[]byte("unlock-success-release-failure"), nil, releaseFailure}, {[]byte("both-failure"), unlockFailure, releaseFailure}} {
		t.Run(string(item.name), func(t *testing.T) {
			events := []string{}
			err := completePhysicalRelease(func() error { events = append(events, "unlock"); return item.unlock }, func() error { events = append(events, "release"); return item.release })
			if err != item.release || len(events) != 2 || events[0] != "unlock" || events[1] != "release" {
				t.Fatal("physical release result/order was masked by unlock")
			}
		})
	}
}

func TestTryDestroyRetainsFailedRegionAndReturnsOnlyClosedError(t *testing.T) {
	region := make([]byte, 128)
	for i := range region {
		region[i] = 0x4a
	}
	attempts := 0
	allowRelease := false
	owner := &Buffer{region: region, data: region[:5:5]}
	owner.release = func(raw []byte) error {
		attempts++
		for _, value := range raw {
			if value != 0 {
				t.Fatal("full original region was not zeroed")
			}
		}
		if !allowRelease {
			return releaseCompletionDiagnostic{}
		}
		region[len(region)-1] = 0x5a
		return nil
	}
	if err := owner.TryDestroy(); err != ErrReleaseIncomplete {
		t.Fatal("failed release did not return closed incomplete result")
	}
	if len(owner.region) != 128 || owner.Bytes() != nil || owner.Len() != 0 || attempts != 1 {
		t.Fatal("failure lost original ownership or reopened data")
	}
	called := false
	if err := owner.Use(func([]byte) error { called = true; return nil }); err != ErrDestroyed || called {
		t.Fatal("failed cleanup admitted another use")
	}
	allowRelease = true
	if err := owner.TryDestroy(); err != nil {
		t.Fatal("explicit cleanup retry failed")
	}
	if owner.region != nil || attempts != 2 {
		t.Fatal("retry did not complete original owner exactly once")
	}
	for i := 0; i < 4; i++ {
		if err := owner.TryDestroy(); err != nil {
			t.Fatal(err)
		}
		owner.Destroy()
	}
	if attempts != 2 || region[len(region)-1] != 0x5a {
		t.Fatal("completed cleanup touched the simulated released address")
	}
}

func TestTryDestroyInsideOwnBorrowRevokesWithoutJoining(t *testing.T) {
	region := make([]byte, 32)
	attempts := 0
	owner := &Buffer{region: region, data: region, release: func([]byte) error { attempts++; return nil }}
	done := make(chan error, 1)
	go func() {
		done <- owner.Use(func(raw []byte) error {
			raw[0] = 0x4a
			if err := owner.TryDestroy(); err != ErrReleaseIncomplete {
				return errors.New("self-borrow attempt joined or completed")
			}
			if raw[0] != 0x4a || attempts != 0 || owner.Bytes() != nil {
				return errors.New("admitted borrow was wiped or new bytes admitted")
			}
			called := false
			if err := owner.Use(func([]byte) error { called = true; return nil }); err != ErrDestroyed || called {
				return errors.New("new use admitted after revoke")
			}
			return nil
		})
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("nonjoining attempt deadlocked its own borrow")
	}
	if err := owner.TryDestroy(); err != nil || attempts != 1 || owner.region != nil {
		t.Fatal("post-borrow completion failed")
	}
}

func TestLegacyDestroyStillWaitsForAdmittedBorrow(t *testing.T) {
	region := make([]byte, 32)
	var attempts atomic.Int32
	owner := &Buffer{region: region, data: region, release: func([]byte) error { attempts.Add(1); return nil }}
	entered, finish, borrowDone, destroyDone := make(chan struct{}), make(chan struct{}), make(chan error, 1), make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(finish) }) }
	defer release()
	go func() {
		borrowDone <- owner.Use(func(raw []byte) error {
			raw[0] = 0x4a
			close(entered)
			<-finish
			if raw[0] != 0x4a {
				return errors.New("borrow wiped early")
			}
			return nil
		})
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("borrow did not enter")
	}
	go func() { owner.Destroy(); close(destroyDone) }()
	select {
	case <-destroyDone:
		t.Fatal("legacy destruction stopped waiting for borrow")
	case <-time.After(25 * time.Millisecond):
	}
	if attempts.Load() != 0 {
		t.Fatal("physical release preceded admitted borrower")
	}
	release()
	select {
	case err := <-borrowDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("borrow did not finish")
	}
	select {
	case <-destroyDone:
	case <-time.After(2 * time.Second):
		t.Fatal("legacy destruction did not finish")
	}
	if attempts.Load() != 1 || owner.Bytes() != nil {
		t.Fatal("legacy completion changed")
	}
}

func TestLegacyDestroyFailureKeepsOwnerForCheckedRecovery(t *testing.T) {
	region := make([]byte, 32)
	attempts := 0
	allow := false
	owner := &Buffer{region: region, data: region}
	owner.release = func([]byte) error {
		attempts++
		if !allow {
			return releaseCompletionDiagnostic{}
		}
		return nil
	}
	owner.Destroy()
	if owner.region == nil || owner.Bytes() != nil || attempts != 1 {
		t.Fatal("void legacy call discarded failed physical ownership")
	}
	allow = true
	if err := owner.TryDestroy(); err != nil || owner.region != nil || attempts != 2 {
		t.Fatal("checked recovery after legacy close failed")
	}
}

func TestConcurrentTryDestroyCopiesNeverDoubleRelease(t *testing.T) {
	region := make([]byte, 32)
	var attempts atomic.Int32
	var allow atomic.Bool
	var released atomic.Bool
	owner := &Buffer{region: region, data: region}
	owner.release = func([]byte) error {
		if released.Load() {
			t.Error("release callback repeated after success")
		}
		attempts.Add(1)
		if !allow.Load() {
			return releaseCompletionDiagnostic{}
		}
		released.Store(true)
		region[0] = 0x5a
		return nil
	}
	var group sync.WaitGroup
	for i := 0; i < 32; i++ {
		group.Add(1)
		go func(copy *Buffer) {
			defer group.Done()
			err := copy.TryDestroy()
			if err != nil && err != ErrReleaseIncomplete {
				t.Error("opaque cleanup error changed")
			}
		}(owner)
	}
	group.Wait()
	if attempts.Load() == 0 || attempts.Load() > 32 || owner.region == nil {
		t.Fatal("one-attempt bound or failed-owner retention changed")
	}
	allow.Store(true)
	if err := owner.TryDestroy(); err != nil {
		t.Fatal(err)
	}
	completedAttempts := attempts.Load()
	for i := 0; i < 32; i++ {
		group.Add(1)
		go func(copy *Buffer) {
			defer group.Done()
			if err := copy.TryDestroy(); err != nil {
				t.Error("completed owner did not remain complete")
			}
		}(owner)
	}
	group.Wait()
	if attempts.Load() != completedAttempts || region[0] != 0x5a {
		t.Fatal("concurrent retry touched released storage")
	}
}

func TestUnlockFailureAfterPhysicalSuccessNeverCausesBufferRetry(t *testing.T) {
	region := make([]byte, 32)
	calls := 0
	owner := &Buffer{region: region, data: region}
	owner.release = func([]byte) error {
		return completePhysicalRelease(func() error { return releaseCompletionDiagnostic{} }, func() error { calls++; region[0] = 0x5a; return nil })
	}
	if err := owner.TryDestroy(); err != nil {
		t.Fatal("advisory unlock failure was made retryable")
	}
	owner.Destroy()
	if err := owner.TryDestroy(); err != nil || calls != 1 || region[0] != 0x5a {
		t.Fatal("successful release was wiped or freed again")
	}
}
