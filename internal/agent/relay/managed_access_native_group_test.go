// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/orderedrollout"
)

// Unlike the permitted-group fixture, this keeps the actual inherited group.
// Some hosts give an owned temporary file a group outside the caller's groups.
func newNativeNonmemberGroupFixture(t *testing.T) *managedAccessFixture {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := root.WriteFile("tls.key", []byte("public inherited-group prerequisite"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := root.Stat("tls.key")
	if err != nil {
		t.Fatal(err)
	}
	uid, gid := fileOwner(info)
	if int(uid) != os.Geteuid() {
		t.Fatal("the native group fixture is not owned by this process")
	}
	directory, err := root.Stat(".")
	if err != nil {
		t.Fatal(err)
	}
	_, directoryGID := fileOwner(directory)
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	if gid != directoryGID || int(gid) == os.Getegid() || slices.Contains(groups, int(gid)) {
		t.Skipf("native inherited/nonmember-group EPERM is unverified: owned temporary file GID=%d, directory GID=%d, process GID=%d; no inherited nonmember GID is available", gid, directoryGID, os.Getegid())
	}
	oldKey, oldCert, err := crypto.GenerateUploadableRSAKeypair(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { secret.Wipe(oldKey) })
	newKey, newCert, err := crypto.GenerateUploadableRSAKeypair(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { secret.Wipe(newKey) })
	for name, data := range map[string][]byte{"tls.crt": newCert, "tls.key": newKey} {
		if err := root.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
		info, err := root.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		if fileUID, fileGID := fileOwner(info); fileUID != uid || fileGID != gid {
			t.Fatal("writing the native fixture changed its original inherited ownership")
		}
	}
	store, err := NewHostRollbackStore(filepath.Join(dir, "state"), "tenant-access")
	if err != nil {
		t.Fatal(err)
	}
	f := &managedAccessFixture{root: root, store: store, profile: connector.LocalOpsConfig{AllowedRoots: []string{dir}},
		certPath: filepath.Join(dir, "tls.crt"), keyPath: filepath.Join(dir, "tls.key"),
		oldFP: connector.CertificateFingerprint(oldCert), newFP: connector.CertificateFingerprint(newCert), targetID: "target-native-group"}
	if err := store.RecordDeploy("files", f.targetID, f.oldFP, oldCert, oldKey); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordDeploy("files", f.targetID, f.newFP, newCert, newKey); err != nil {
		t.Fatal(err)
	}
	f.ledgerName = filepath.Join("state", filepath.Base(store.statePath("files", f.targetID)))
	f.target, err = json.Marshal(HostTargetConfig{CertPath: f.certPath, KeyPath: f.keyPath})
	if err != nil {
		t.Fatal(err)
	}
	store.Files().Record("files", f.targetID, f.newFP, []string{f.certPath, f.keyPath})
	if recorded, ok := store.Files().files[f.keyPath]; !ok || recorded.UID != uid || recorded.GID != gid {
		t.Fatal("the native fixture did not record its exact original inherited ownership")
	}
	return f
}

func TestNativeNonmemberGroupRollbackPreservesDesiredOwnership(t *testing.T) {
	for _, ordered := range []bool{false, true} {
		name := "ordinary"
		if ordered {
			name = "ordered"
		}
		t.Run(name, func(t *testing.T) {
			f := newNativeNonmemberGroupFixture(t)
			watch := f.store.Files()
			if watch.restore != nil {
				t.Fatal("the native regression must use the stock restoration function")
			}
			before := map[string]managedFile{}
			for path, file := range watch.files {
				before[path] = file
			}
			want := before[f.keyPath]
			watchBytes := f.stateBytes(t, filepath.Join("state", managedFilesStateName))
			ledgerBytes := f.stateBytes(t, f.ledgerName)
			memberGID := os.Getegid()
			if err := f.root.Chown("tls.key", -1, memberGID); err != nil {
				t.Fatal(err)
			}
			checkActualOwner := func(when string) {
				t.Helper()
				info, err := f.root.Stat("tls.key")
				if err != nil {
					t.Fatal(err)
				}
				if uid, gid := fileOwner(info); uid != want.UID || int(gid) != memberGID {
					t.Errorf("%s: actual key owner=%d:%d; want unchanged UID=%d and member GID=%d", when, uid, gid, want.UID, memberGID)
				}
			}
			checkActualOwner("after the owned key moved to a member group")
			// This is the real platform operation, without the SIM restore callback.
			// A privileged account that can restore this group has no EPERM proof.
			if err := restoreAccess(f.profile, f.keyPath, want); !errors.Is(err, syscall.EPERM) {
				t.Fatalf("native prerequisite failed: stock restoration to original nonmember GID=%d returned %v, want EPERM from an unprivileged owner", want.GID, err)
			}
			checkActualOwner("after the native EPERM probe")
			t.Logf("stock restoration returned native EPERM: original UID:GID=%d:%d; actual member GID=%d", want.UID, want.GID, memberGID)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			ch := &trustTestChannel{}
			done := runJob(ctx, ch, nil, f.profile, nil, nil, f.store, f.job(t, ordered))
			if ordered {
				if !done || len(ch.reports) != 1 || ch.reports[0].outcome != OutcomeExecuted {
					t.Errorf("ordered failure acknowledgement changed: done=%v reports=%+v", done, ch.reports)
				} else {
					var report orderedrollout.Report
					if err := json.Unmarshal([]byte(ch.reports[0].detail), &report); err != nil || report.Answer == nil ||
						len(report.Answer.Units) != 1 || report.Answer.Units[0].State != orderedrollout.UnitFailed {
						t.Errorf("native EPERM was not a failed ordered unit: %+v err=%v", report, err)
					}
				}
			} else if done || len(ch.reports) != 2 || ch.reports[0].outcome != transport.JobOutcomeAuthorizeRollback ||
				ch.reports[1].outcome != OutcomeFailed || ch.reports[1].detail != transport.RollbackFailedAtTarget {
				t.Errorf("native EPERM was not a failed ordinary rollback: done=%v reports=%+v", done, ch.reports)
			}
			checkActualOwner("after rollback refused to change the group")
			reopened, err := NewHostRollbackStore(f.store.root, "tenant-access")
			if err != nil {
				t.Fatal(err)
			}
			for label, observed := range map[string]*ManagedFiles{"running": watch, "reopened": reopened.Files()} {
				for path, original := range before {
					if observed.files[path] != original {
						t.Errorf("%s watcher adopted actual metadata for %s; original desired GID=%d", label, filepath.Base(path), original.GID)
					}
				}
				observed.Check()
				ownerDrift := false
				if report := observed.Report(); report != nil {
					for _, change := range report.Changed {
						if change.Path == f.keyPath && slices.Contains(change.Differences, transport.ManagedFileOwner) {
							ownerDrift = true
						}
					}
				}
				if !ownerDrift {
					t.Errorf("%s watcher lost the original nonmember-group ownership drift", label)
				}
			}
			if !bytes.Equal(watchBytes, f.stateBytes(t, filepath.Join("state", managedFilesStateName))) ||
				!bytes.Equal(ledgerBytes, f.stateBytes(t, f.ledgerName)) {
				t.Error("native EPERM replaced persisted trusted ownership or sealed rollback state")
			}
		})
	}
}
