// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package connector

import (
	"bytes"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An account that owns the folder of its certificate puts a link to another
// service's folder in its place. The next renewal must not follow it.
func TestARenewalDoesNotFollowALinkedFolder(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	web, payroll := filepath.Join(root, "web"), filepath.Join(root, "payroll")
	for _, dir := range []string{web, payroll} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(payroll, "server.key"), "the key of payroll")
	write(filepath.Join(payroll, "server.crt"), "the certificate of payroll")
	ops, err := NewLocalOps(LocalOpsConfig{AllowedRoots: []string{root}})
	if err != nil {
		t.Fatal(err)
	}
	deliver := func(round string) error {
		return ops.(*localOps).WriteFiles([]FileWrite{
			{Path: filepath.Join(web, "server.key"), Data: []byte("web key " + round)},
			{Path: filepath.Join(web, "server.crt"), Data: []byte("web certificate " + round)},
		})
	}
	if err := deliver("first"); err != nil {
		t.Fatal(err)
	}
	// The account of the web server owns its folder and puts a link in its place.
	if err := os.Rename(web, web+".mine"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(payroll, web); err != nil {
		t.Fatal(err)
	}
	err = deliver("renewed")
	key, _ := os.ReadFile(filepath.Join(payroll, "server.key")) // #nosec G304 -- a file of this test (CWE-22)
	crt, _ := os.ReadFile(filepath.Join(payroll, "server.crt")) // #nosec G304 -- a file of this test (CWE-22)
	t.Logf("renewal = %v; payroll holds %q and %q", err, key, crt)
	if string(key) != "the key of payroll" || string(crt) != "the certificate of payroll" {
		t.Error("the renewal of the web server's certificate replaced the key and the certificate of payroll")
	}
}

// A link that was there when the destination was set up keeps working, and the
// operator is told; a link that the profile names may also move.
func TestLinkedFoldersThatStayOrAreNamedKeepWorking(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	first, second, current := filepath.Join(root, "release-1"), filepath.Join(root, "release-2"), filepath.Join(root, "current")
	for _, dir := range []string{first, second} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(first, current); err != nil {
		t.Fatal(err)
	}
	memory := filepath.Join(t.TempDir(), "linked-folders.json")
	deliver := func(delivered bool, named []string) (string, error) {
		t.Helper()
		folders, err := OpenFolderMemory(memory)
		if err != nil {
			t.Fatal(err)
		}
		notes := &LinkNotes{}
		ops, err := NewLocalOps(LocalOpsConfig{AllowedRoots: []string{root}, AllowedLinks: named, Folders: folders, Delivered: delivered, Notes: notes})
		if err != nil {
			t.Fatal(err)
		}
		err = ops.(*localOps).WriteFile(filepath.Join(current, "server.crt"), []byte("certificate"))
		return notes.AppendTo(""), err
	}
	if _, err := deliver(false, nil); !errors.Is(err, ErrLocalPathRefused) {
		t.Fatalf("a new destination through a link that this account made: %v", err)
	}
	if note, err := deliver(true, nil); err != nil || !strings.Contains(note, "allowed_links") {
		t.Fatalf("a destination that was delivered through the link before: %q, %v", note, err)
	}
	if err := os.Remove(current); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(second, current); err != nil {
		t.Fatal(err)
	}
	if _, err := deliver(true, nil); !errors.Is(err, ErrLocalPathRefused) {
		t.Fatalf("a link that moved: %v", err)
	}
	if note, err := deliver(true, []string{current}); err != nil || note != "" {
		t.Fatalf("a link that the profile names: %q, %v", note, err)
	}
	if _, err := os.Stat(filepath.Join(second, "server.crt")); err != nil {
		t.Fatal(err)
	}
}

// Exercise both diagnostics on the real write path with a distinctive payload.
// Neither the host log nor the job's link notice may contain that payload.
func TestLinkedFolderAndModeNoticesOmitFileContents(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir, link := filepath.Join(root, "first"), filepath.Join(root, "current")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	putFile(t, filepath.Join(dir, "payload"), 0o644)
	notes := &LinkNotes{}
	ops, err := NewLocalOps(LocalOpsConfig{AllowedRoots: []string{root}, Delivered: true, Notes: notes})
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&output)
	marker := []byte("example-file-content-7ad6")
	if err := ops.WriteFile(filepath.Join(link, "payload"), marker); err != nil {
		t.Fatal(err)
	}
	note := notes.AppendTo("")
	if !strings.Contains(note, "allowed_links") || !strings.Contains(output.String(), "allowed_links") ||
		!strings.Contains(output.String(), "mode 0640 instead of 0644") || modeOf(t, filepath.Join(dir, "payload")) != 0o640 {
		t.Fatalf("expected both the link and the mode warning, got %q and %q", note, output.String())
	}
	if bytes.Contains(output.Bytes(), marker) || bytes.Contains([]byte(note), marker) {
		t.Fatal("file contents appeared in connector diagnostics")
	}
}
