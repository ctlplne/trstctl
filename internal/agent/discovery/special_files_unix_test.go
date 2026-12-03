// SPDX-License-Identifier: BUSL-1.1

//go:build unix

package discovery_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"trstctl.com/trstctl/internal/agent/discovery"
)

// within runs discover on its own goroutine and fails the test if it does not
// return in time, as a scan blocked in open(2) on a FIFO never would. The FIFO
// is opened for writing on failure so the blocked goroutine ends with the test.
func within(t *testing.T, fifo string, discover func() []discovery.Found) []discovery.Found {
	t.Helper()
	done := make(chan []discovery.Found, 1)
	go func() { done <- discover() }()
	select {
	case found := <-done:
		return found
	case <-time.After(5 * time.Second):
		if w, err := os.OpenFile(fifo, os.O_RDWR|unix.O_NONBLOCK, 0); err == nil { // #nosec G304 -- test-owned FIFO opened only to unblock a failed regression
			_ = w.Close()
		}
		t.Fatal("the scan blocked on a FIFO")
		return nil
	}
}

func plantSpecialFiles(t *testing.T, dir string) (fifo string) {
	t.Helper()
	fifo = filepath.Join(dir, "planted.fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("no FIFOs here: %v", err)
	}
	if err := os.Symlink(fifo, filepath.Join(dir, "link-to-fifo.pem")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/zero", filepath.Join(dir, "link-to-zero.pem")); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(dir, "real.crt"), []byte(cert1))
	// A hash link to a real certificate stays supported (/etc/ssl/certs).
	if err := os.Symlink(filepath.Join(dir, "real.crt"), filepath.Join(dir, "hash.0")); err != nil {
		t.Fatal(err)
	}
	return fifo
}

// C0025: a FIFO or a link to /dev/zero under a scanned root neither blocks the
// scan nor is read without bound; a link to a regular certificate still is.
func TestFilesystemSourceSkipsFIFOsAndEndlessLinksC0025(t *testing.T) {
	dir := t.TempDir()
	fifo := plantSpecialFiles(t, dir)
	found := within(t, fifo, func() []discovery.Found {
		found, err := discovery.NewFilesystemSource(dir).Discover(context.Background())
		if err != nil {
			t.Error(err)
		}
		return found
	})
	if len(found) != 2 { // real.crt and the hash link to it
		t.Fatalf("found %d certificates, want the certificate and its link (2)", len(found))
	}
}

// C0197: the trust-store walkers hold the same line.
func TestTrustStoreSourceSkipsFIFOsAndEndlessLinksC0197(t *testing.T) {
	dir := t.TempDir()
	fifo := plantSpecialFiles(t, dir)
	found := within(t, fifo, func() []discovery.Found {
		found, err := discovery.NewOSTrustStoreSource("linux", dir).Discover(context.Background())
		if err != nil {
			t.Error(err)
		}
		return found
	})
	if len(found) != 2 {
		t.Fatalf("found %d anchors, want 2", len(found))
	}
}

// C0249: one file cannot contribute an unbounded number of certificates (each
// finding carries a copy of the file's chain list, so the cost was quadratic).
func TestFilesystemSourceCapsCertificatesPerFileC0249(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "many.pem"), []byte(strings.Repeat(cert1, 500)))
	found, err := discovery.NewFilesystemSource(dir).Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 128 {
		t.Fatalf("found %d certificates from one file, want the per-file cap of 128", len(found))
	}
	for _, f := range found {
		if len(f.Chain) > 127 {
			t.Fatalf("a finding carries %d chain entries", len(f.Chain))
		}
	}
}

// C0251: a FIFO planted where the scan looks for a companion file (Java's
// lib/modules) ends the read with an error, not a block.
func TestJavaModuleImageFIFOIsNotOpenedC0251(t *testing.T) {
	home := t.TempDir()
	mustWrite(t, filepath.Join(home, "release"), []byte("JAVA_VERSION=\"21.0.1\"\n"))
	if err := os.MkdirAll(filepath.Join(home, "lib"), 0o700); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(home, "lib", "modules")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("no FIFOs here: %v", err)
	}
	done := make(chan []discovery.LibraryFound, 1)
	go func() {
		found, _ := discovery.NewCryptoLibrarySource(nil, nil).WithJava(home).Discover(context.Background())
		done <- found
	}()
	select {
	case found := <-done:
		if len(found) != 1 || found[0].PQHybrid != discovery.PQHybridUnknown {
			t.Fatalf("found %+v, want the installation with an unknown post-quantum answer", found)
		}
	case <-time.After(5 * time.Second):
		if w, err := os.OpenFile(fifo, os.O_RDWR|unix.O_NONBLOCK, 0); err == nil { // #nosec G304 -- test-owned FIFO opened only to unblock a failed regression
			_ = w.Close()
		}
		t.Fatal("the Java scan blocked on a FIFO")
	}
}
