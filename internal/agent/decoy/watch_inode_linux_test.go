// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package decoy

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// C0247: the decoy is identified by device and inode, so a name other than the
// planted one (a hard link) identifies it too.
func TestDecoyIsIdentifiedByInodeC0247(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "id_ed25519_backup")
	decoys, err := Plant([]string{path}, filepath.Join(dir, "decoys.json"))
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "innocent-name")
	if err := os.Link(path, link); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	files := plantedInodes(decoys)
	var st unix.Stat_t
	if err := unix.Stat(link, &st); err != nil {
		t.Fatal(err)
	}
	if got := files[fileID{dev: uint64(st.Dev), ino: uint64(st.Ino)}]; got != path {
		t.Fatalf("the hard link resolved to %q, want the planted path %q", got, path)
	}
}

// C0247: reading the decoy through a hard link is reported (with fanotify, the
// name the opener used no longer decides; inotify reported it already).
func TestOpenThroughAHardLinkIsReportedC0247(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "id_ed25519_backup")
	decoys, err := Plant([]string{path}, filepath.Join(dir, "decoys.json"))
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "innocent-name")
	if err := os.Link(path, link); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	accesses := make(chan Access, 8)
	go func() { _, _ = Watch(ctx, decoys, func(a Access) { accesses <- a }) }()
	time.Sleep(500 * time.Millisecond)
	if err := exec.Command("cat", link).Run(); err != nil { // #nosec G204 -- the test's own link path (CWE-78)
		t.Fatal(err)
	}
	select {
	case got := <-accesses:
		if got.Path != path {
			t.Fatalf("reported %q, want the planted path", got.Path)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("an open through a hard link was not reported")
	}
}
