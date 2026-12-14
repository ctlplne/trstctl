// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"trstctl.com/trstctl/internal/connector/native/filepolicy"
)

func TestServiceReadGroupExactGrantAndRecovery(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "bundle.pem")
	gid := os.Getegid()
	if gid == 0 {
		gid = 99
	}
	grant := filepolicy.ReadGroup{Connector: "haproxy", Path: file, GID: gid}
	cfg := LocalOpsConfig{AllowedRoots: []string{dir}, ServiceReadGroups: []filepolicy.ReadGroup{grant}}
	if err := os.WriteFile(file, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	old, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := NewLocalOps(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// The compiled grant must not track changes to a caller's slice.
	cfg.ServiceReadGroups[0].GID = 0
	host := raw.(*localOps)
	if err := host.WriteFile(file, []byte("raw")); !errors.Is(err, ErrLocalPathRefused) {
		t.Fatalf("unexpected raw write result: %v", err)
	}
	other := &localActivation{localOps: host, family: "nginx"}
	if err := other.WriteFile(file, []byte("other")); !errors.Is(err, ErrLocalPathRefused) {
		t.Fatalf("wrong service result: %v", err)
	}
	if err := other.finish(false); err != nil {
		t.Fatal(err)
	}
	batch := &localActivation{localOps: host, family: "haproxy"}
	if err := batch.WriteFile(file, []byte("next")); err != nil {
		t.Fatal(err)
	}
	if err := batch.ExecContext(context.Background(), "unconfigured", nil); err == nil || !batch.published {
		t.Fatalf("expected activation refusal: %v", err)
	}
	staged, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if staged.Mode().Perm() != 0o640 || int64(staged.Sys().(*syscall.Stat_t).Gid) != int64(gid) || os.SameFile(old, staged) {
		t.Fatalf("wrong replacement attributes: %v", staged)
	}
	if err := batch.finish(false); err != nil {
		t.Fatal(err)
	}
	restored, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(old, restored) || restored.Mode().Perm() != 0o600 || !sameFileOwner(old, restored) {
		t.Fatal("failed reload lost the original file permissions")
	}
	children, err := os.ReadDir(dir)
	if err != nil || len(children) != 1 {
		t.Fatalf("leftovers: %v %v", children, err)
	}
}
func TestServiceReadGroupRejectsAliases(t *testing.T) {
	root := t.TempDir()
	direct := filepath.Join(root, "direct")
	link := filepath.Join(root, "alias")
	if err := os.Mkdir(direct, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(direct, link); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{link, direct, filepath.Join(link, "leaf.pem")} {
		cfg := LocalOpsConfig{AllowedRoots: []string{root}, ServiceReadGroups: []filepolicy.ReadGroup{{Connector: "haproxy", Path: name, GID: 99}}}
		if _, err := NewLocalOps(cfg); !errors.Is(err, ErrLocalPathRefused) {
			t.Fatalf("%s accepted or wrong refusal: %v", name, err)
		}
	}
}
