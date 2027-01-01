//go:build darwin && cgo

// SPDX-License-Identifier: BUSL-1.1

package secret

import (
	"errors"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"trstctl.com/trstctl/internal/crypto/secret/internal/darwinregiontest"
)

// Only Mach mapping metadata for this explicitly owned fixture page is read.
// No private bytes are searched and no retired data view is dereferenced.
func releaseCompletionDarwinMapped(address uintptr) (bool, error) {
	page := unix.Getpagesize()
	if page <= 0 || page > 1<<20 {
		return false, errors.New("invalid fixture page size")
	}
	if address == 0 || address%uintptr(page) != 0 || address > ^uintptr(0)-uintptr(page) {
		return false, errors.New("invalid owned fixture page")
	}
	return darwinregiontest.MappedPage(address, uintptr(page))
}

func TestTryDestroyNativeDarwinRetainsFailureThenActuallyUnmaps(t *testing.T) {
	owner, err := NewProtected(48)
	if err != nil {
		t.Fatal("native protected allocation unavailable")
	}
	defer owner.Destroy()
	var core unix.Rlimit
	if err = unix.Getrlimit(unix.RLIMIT_CORE, &core); err != nil || core.Cur != 0 || core.Max != 0 {
		t.Fatal("actual process core exclusion absent")
	}
	address := uintptr(unsafe.Pointer(unsafe.SliceData(owner.region))) // #nosec G103 -- known owned public-fixture mapping address, used only for metadata.
	actualRelease := owner.release
	attempts := 0
	if err = owner.Use(func(raw []byte) error {
		for i := range raw {
			raw[i] = 0x4a
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	owner.release = func(region []byte) error {
		attempts++
		if attempts == 1 {
			for _, value := range region {
				if value != 0 {
					t.Fatal("native original region not zero before release")
				}
			}
			return releaseCompletionDiagnostic{}
		}
		return actualRelease(region)
	}
	if err = owner.TryDestroy(); err != ErrReleaseIncomplete || len(owner.region) == 0 || owner.Bytes() != nil {
		t.Fatal("native failed release lost ownership or reopened access")
	}
	if mapped, err := releaseCompletionDarwinMapped(address); err != nil || !mapped {
		t.Fatal("retained native fixture mapping absent")
	}
	if err = owner.TryDestroy(); err != nil || owner.region != nil || attempts != 2 {
		t.Fatal("native checked retry did not complete")
	}
	if mapped, err := releaseCompletionDarwinMapped(address); err != nil || mapped {
		t.Fatal("native fixture mapping survived release")
	}
	owner.Destroy()
	if err = owner.TryDestroy(); err != nil || attempts != 2 {
		t.Fatal("native completed owner retried physical release")
	}
}

func TestTryDestroyNativeDarwinBorrowBusyPreservesMapping(t *testing.T) {
	owner, err := NewProtected(32)
	if err != nil {
		t.Fatal("native protected allocation unavailable")
	}
	defer owner.Destroy()
	address := uintptr(unsafe.Pointer(unsafe.SliceData(owner.region))) // #nosec G103 -- known owned public-fixture mapping address, used only for metadata.
	entered, finish, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	var once sync.Once
	release := func() { once.Do(func() { close(finish) }) }
	defer release()
	go func() {
		done <- owner.Use(func(raw []byte) error {
			for i := range raw {
				raw[i] = 0x4a
			}
			close(entered)
			<-finish
			return nil
		})
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("native borrow did not enter")
	}
	if err = owner.TryDestroy(); err != ErrReleaseIncomplete || owner.Bytes() != nil {
		t.Fatal("native busy attempt did not revoke without joining")
	}
	if mapped, err := releaseCompletionDarwinMapped(address); err != nil || !mapped {
		t.Fatal("admitted native mapping retired early")
	}
	release()
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("native borrow did not finish")
	}
	if err = owner.TryDestroy(); err != nil {
		t.Fatal("native post-borrow release failed")
	}
	if mapped, err := releaseCompletionDarwinMapped(address); err != nil || mapped {
		t.Fatal("native post-borrow mapping still present")
	}
}

// Exercise the exact Cgo query route used by the two release tests. PROT_NONE
// remains a mapping; only successful physical unmap makes this owned page absent.
func TestNativeDarwinMachOracleDistinguishesProtectedAndUnmappedPages(t *testing.T) {
	page := unix.Getpagesize()
	if page <= 0 || page > 1<<20 {
		t.Fatal("invalid fixture page size")
	}
	region, err := unix.Mmap(-1, 0, page, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if err != nil {
		t.Fatal("stock fixture mapping unavailable")
	}
	live := true
	defer func() {
		if live {
			if err := unix.Munmap(region); err != nil {
				t.Error("stock fixture cleanup failed")
			}
		}
	}()
	address := uintptr(unsafe.Pointer(unsafe.SliceData(region))) // #nosec G103 -- exact owned synthetic mapping address for metadata only; no retired bytes are accessed.
	if err = unix.Mlock(region); err != nil {
		t.Fatal("stock fixture lock unavailable")
	}
	if mapped, err := releaseCompletionDarwinMapped(address); err != nil || !mapped {
		t.Fatal("stock locked fixture mapping absent")
	}
	if err = unix.Munlock(region); err != nil {
		t.Fatal("stock fixture unlock failed")
	}
	if err = unix.Mprotect(region, unix.PROT_NONE); err != nil {
		t.Fatal("stock fixture protection change failed")
	}
	if mapped, err := releaseCompletionDarwinMapped(address); err != nil || !mapped {
		t.Fatal("PROT_NONE fixture incorrectly classified as unmapped")
	}
	if err = unix.Munmap(region); err != nil {
		t.Fatal("stock fixture physical release failed")
	}
	live = false
	region = nil
	if mapped, err := releaseCompletionDarwinMapped(address); err != nil || mapped {
		t.Fatal("stock released fixture still mapped")
	}
}

func TestNativeDarwinMachOracleRejectsInvalidRanges(t *testing.T) {
	page := unix.Getpagesize()
	if page <= 0 || page > 1<<20 {
		t.Fatal("invalid fixture page size")
	}
	pageBytes := uintptr(page)
	for _, tc := range []struct {
		name    []byte
		address uintptr
		length  uintptr
	}{
		{[]byte("zero-address"), 0, pageBytes},
		{[]byte("unaligned-address"), 1, pageBytes},
		{[]byte("zero-page"), pageBytes, 0},
		{[]byte("invalid-page-power"), pageBytes, pageBytes + 1},
		{[]byte("wrong-native-page"), pageBytes, pageBytes / 2},
		{[]byte("overflow"), ^uintptr(0) & ^(pageBytes - 1), pageBytes},
	} {
		t.Run(string(tc.name), func(t *testing.T) {
			if mapped, err := darwinregiontest.MappedPage(tc.address, tc.length); err == nil || mapped {
				t.Fatal("invalid mapping query did not fail closed")
			}
		})
	}
}
