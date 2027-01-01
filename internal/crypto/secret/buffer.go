// SPDX-License-Identifier: BUSL-1.1

package secret

import (
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
)

// ErrInvalidSize is returned by New when the requested size is not positive.
var ErrInvalidSize = errors.New("secret: size must be positive")

// ErrDestroyed is returned by Use when the buffer has already been destroyed.
var ErrDestroyed = errors.New("secret: buffer has been destroyed")

// ErrReleaseIncomplete means an exclusive cleanup attempt could not complete.
// The original owner remains revoked and retained; a later attempt may retry.
var ErrReleaseIncomplete = errors.New("secret: physical release incomplete")

// Buffer holds secret material in locked, non-dumpable, zeroizable memory when
// its backend supports protection. New/NewFrom may use a heap fallback: it is
// wiped and references dropped, without OS unmapping or locking. The zero value
// is unusable. Create with New/NewFrom; Destroy is safe repeatedly/concurrently.
//
// Lifetime (AN-8): TryDestroy checks backend cleanup; mapped/VirtualFree backends
// confirm physical release. Heap cleanup does not mean an OS release occurred.
// Every Bytes view is invalid after revocation, including failed cleanup.
// Use guards admitted borrows; retain this Buffer until TryDestroy succeeds.
// Logical closure or a void Destroy call cannot confirm backend completion.
type Buffer struct {
	mu        sync.RWMutex
	region    []byte // full backend-owned backing; page-rounded on native paths
	data      []byte // user-facing view into region (region[:size])
	release   func([]byte) error
	freed     bool
	revoked   atomic.Bool
	completed atomic.Bool
}

// New allocates a zeroed Buffer using its platform backend. Protection requires
// backend support; an ordinary heap fallback is not OS-locked or non-dumpable.
func New(size int) (*Buffer, error) {
	if size <= 0 {
		return nil, ErrInvalidSize
	}
	region, err := alloc(size)
	if err != nil {
		return nil, err
	}
	return &Buffer{region: region, data: region[:size:size]}, nil
}

// NewProtected is the fail-closed allocation path for plaintext recovered
// only to authenticate a sealed rewrap pair. It never uses the ordinary heap
// fallback available to other Buffer callers on unsupported platforms.
func NewProtected(size int) (*Buffer, error) {
	if size <= 0 {
		return nil, ErrInvalidSize
	}
	region, err := allocProtected(size)
	if err != nil {
		return nil, err
	}
	return &Buffer{region: region, data: region[:size:size], release: freeProtected}, nil
}

// NewFrom copies src into a Buffer with New's backend guarantees; it leaves src
// unchanged. Callers wipe src themselves when it is no longer needed.
func NewFrom(src []byte) (*Buffer, error) {
	b, err := New(len(src))
	if err != nil {
		return nil, err
	}
	copy(b.data, src)
	return b, nil
}

// Bytes returns the secret bytes for use. The slice is valid only until Destroy
// and must not be retained afterward. It is nil once the buffer is destroyed.
//
// Bytes releases mu before the caller reads the slice, so it is safe ONLY when
// no other goroutine can Destroy this buffer during the read. When a concurrent
// Destroy is possible — every key custodied by the signer, which serves both
// Sign and DestroyKey — use Use instead.
func (b *Buffer) Bytes() []byte {
	if b.revoked.Load() {
		return nil
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.revoked.Load() {
		return nil
	}
	return b.data
}

// Use borrows the secret bytes for the duration of fn while holding the read
// side of mu, so the region cannot be wiped or released mid-read: a concurrent
// Destroy blocks until every in-flight Use has returned. If the buffer is
// already destroyed, fn is not called and ErrDestroyed is returned.
//
// fn must not retain the slice after it returns, and must not call Destroy or
// Use on the same Buffer: sync.RWMutex is not reentrant and does not starve
// writers, so a nested borrow behind a queued Destroy deadlocks.
func (b *Buffer) Use(fn func([]byte) error) error {
	if b.revoked.Load() {
		return ErrDestroyed
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.freed || b.revoked.Load() {
		return ErrDestroyed
	}
	err := fn(b.data)
	runtime.KeepAlive(b)
	return err
}

// Len returns the logical secret size (0 after revocation, not a physical-release proof).
func (b *Buffer) Len() int {
	if b.revoked.Load() {
		return 0
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.revoked.Load() {
		return 0
	}
	return len(b.data)
}

// Destroy revokes admission, waits for Use callbacks, and attempts backend cleanup.
// Mapped/VirtualFree backends report physical release; heap fallback is wiped
// and references dropped. Failure retains the original region for a later retry.
// Completion-sensitive lifecycles retain this Buffer and check TryDestroy;
// neither a void Destroy call nor heap cleanup alone proves physical unmapping.
func (b *Buffer) Destroy() {
	b.revoked.Store(true)
	if b.completed.Load() {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	_ = b.destroyLocked()
}

// TryDestroy revokes admission and attempts exclusive backend cleanup without joining.
// Nil confirms backend cleanup: heap fallback is wiped and references dropped, not OS-unmapped/locked;
// mapped/VirtualFree backends confirm physical release. A live borrow or concurrent attempt returns ErrReleaseIncomplete.
// Safe inside Use: it does not wait; the borrow must finish before wipe. Cleanup retry never reopens admission.
func (b *Buffer) TryDestroy() error {
	if b == nil || b.completed.Load() {
		return nil
	}
	b.revoked.Store(true)
	if !b.mu.TryLock() {
		if b.completed.Load() {
			return nil
		}
		return ErrReleaseIncomplete
	}
	defer b.mu.Unlock()
	return b.destroyLocked()
}

// A release callback reports backend cleanup: heap free is a no-op after wipe;
// native unmap/VirtualFree success is physical release. Errors retain the region for retry.
func (b *Buffer) destroyLocked() error {
	if len(b.region) == 0 {
		b.data = nil
		b.freed = true
		b.completed.Store(true)
		return nil
	}
	Wipe(b.region)
	b.data = nil
	b.freed = true
	var releaseErr error
	if b.release != nil {
		releaseErr = b.release(b.region)
	} else {
		releaseErr = free(b.region)
	}
	if releaseErr != nil {
		return ErrReleaseIncomplete
	}
	b.region = nil
	b.completed.Store(true)
	return nil
}

// Wipe sets every byte of b to zero. runtime.KeepAlive prevents the compiler
// from treating the writes as dead and eliminating them.
func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}
