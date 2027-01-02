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
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/orderedrollout"
)

type managedAccessFixture struct {
	root       *os.Root
	store      *HostRollbackStore
	profile    connector.LocalOpsConfig
	target     json.RawMessage
	certPath   string
	keyPath    string
	oldFP      string
	newFP      string
	targetID   string
	ledgerName string
}

func newManagedAccessFixture(t *testing.T) *managedAccessFixture {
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
	// This positive fixture must be able to restore the ownership it records.
	if err := root.Chown(".", -1, os.Getegid()); err != nil {
		t.Fatal(err)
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
		uid, gid := fileOwner(info)
		if int(uid) != os.Geteuid() || int(gid) != os.Getegid() {
			t.Fatal("fixture ownership is not the process's permitted owner/group")
		}
	}
	store, err := NewHostRollbackStore(filepath.Join(dir, "state"), "tenant-access")
	if err != nil {
		t.Fatal(err)
	}
	f := &managedAccessFixture{root: root, store: store, profile: connector.LocalOpsConfig{AllowedRoots: []string{dir}},
		certPath: filepath.Join(dir, "tls.crt"), keyPath: filepath.Join(dir, "tls.key"),
		oldFP: connector.CertificateFingerprint(oldCert), newFP: connector.CertificateFingerprint(newCert), targetID: "target-access"}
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
	return f
}

func (f *managedAccessFixture) job(t *testing.T, ordered bool) Job {
	t.Helper()
	var intent any = RollbackIntent{Connector: "files", Target: "host", TargetID: f.targetID,
		PredecessorFingerprint: f.oldFP, SuccessorFingerprint: f.newFP, TargetConfig: f.target}
	kind := KindConnectorRollback
	if ordered {
		kind = orderedrollout.JobStep
		intent = orderedrollout.StepPayload{
			Ref:    orderedrollout.JobRef{RunID: "run-access", DestinationID: f.targetID, Phase: orderedrollout.PhaseUndo},
			Target: orderedrollout.JobTarget{TargetID: f.targetID, TargetName: "host", Connector: "files", Config: f.target},
			Request: orderedrollout.Request{Phase: orderedrollout.PhaseUndo, Units: []string{f.targetID},
				Old: &orderedrollout.Certificate{Fingerprint: f.oldFP}, New: &orderedrollout.Certificate{Fingerprint: f.newFP}},
		}
	}
	payload, err := json.Marshal(intent)
	if err != nil {
		t.Fatal(err)
	}
	return Job{JobID: 72, Attempt: 1, Kind: kind, Payload: payload}
}

func (f *managedAccessFixture) stateBytes(t *testing.T, name string) []byte {
	t.Helper()
	data, err := f.root.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestManagedAccessFailureRetainsRollbackState(t *testing.T) {
	for _, ordered := range []bool{false, true} {
		for _, failAt := range []int{1, 2} {
			name := "ordinary/pre"
			if ordered {
				name = "ordered/pre"
			}
			if failAt == 2 {
				name = name[:len(name)-3] + "post"
			}
			t.Run(name, func(t *testing.T) {
				f := newManagedAccessFixture(t)
				watch := f.store.Files()
				before := map[string]managedFile{}
				for path, file := range watch.files {
					before[path] = file
				}
				watchBytes := f.stateBytes(t, filepath.Join("state", managedFilesStateName))
				ledgerBytes := f.stateBytes(t, f.ledgerName)
				if err := f.root.Chmod("tls.key", 0o400); err != nil {
					t.Fatal(err)
				}
				keyCalls, injected := 0, false
				// Count only the key path: reapplyAccess's map iteration is unordered.
				// This is a deterministic permission-failure SIM, not OS authority proof.
				watch.restore = func(profile connector.LocalOpsConfig, path string, want managedFile) error {
					if path == f.keyPath {
						keyCalls++
						if keyCalls == failAt {
							injected = true
							if err := f.root.Chmod("tls.key", 0o400); err != nil {
								return err
							}
							return os.ErrPermission
						}
					}
					return restoreAccess(profile, path, want)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				ch := &trustTestChannel{}
				done := runJob(ctx, ch, nil, f.profile, nil, nil, f.store, f.job(t, ordered))
				if !injected {
					t.Fatal("the real rollback did not reach the injected access failure")
				}
				if ordered {
					// An accepted structured failure remains an acknowledged job.
					if !done || len(ch.reports) != 1 || ch.reports[0].outcome != OutcomeExecuted {
						t.Errorf("ordered acknowledgement changed: done=%v reports=%+v", done, ch.reports)
					} else {
						var report orderedrollout.Report
						if err := json.Unmarshal([]byte(ch.reports[0].detail), &report); err != nil || report.Answer == nil ||
							len(report.Answer.Units) != 1 || report.Answer.Units[0].State != orderedrollout.UnitFailed {
							t.Errorf("access failure was not a failed ordered unit: %+v err=%v", report, err)
						}
					}
				} else if done || len(ch.reports) != 2 || ch.reports[0].outcome != transport.JobOutcomeAuthorizeRollback ||
					ch.reports[1].outcome != OutcomeFailed || ch.reports[1].detail != transport.RollbackFailedAtTarget {
					t.Errorf("access failure was not reported: done=%v reports=%+v", done, ch.reports)
				}
				for path, want := range before {
					if watch.files[path] != want {
						t.Errorf("failed rollback adopted actual metadata for %s", filepath.Base(path))
					}
				}
				if !bytes.Equal(watchBytes, f.stateBytes(t, filepath.Join("state", managedFilesStateName))) ||
					!bytes.Equal(ledgerBytes, f.stateBytes(t, f.ledgerName)) {
					t.Error("failed rollback replaced persisted trusted state")
				}
				reopened, err := NewHostRollbackStore(f.store.root, "tenant-access")
				if err != nil {
					t.Fatal(err)
				}
				for path, want := range before {
					if reopened.Files().files[path] != want {
						t.Errorf("reopened watch lost trusted metadata for %s", filepath.Base(path))
					}
				}
				watch.Check()
				keyDrift := false
				for _, change := range watch.Report().Changed {
					if change.Path == f.keyPath && slices.Contains(change.Differences, transport.ManagedFileMode) {
						keyDrift = change.WantMode == 0o600 && change.Mode == 0o400
					}
				}
				if !keyDrift {
					t.Error("the original access drift disappeared after failed repair")
				}
				if !ordered {
					// The same fixed callback fails once; retry must restore normally.
					retry := &trustTestChannel{}
					if !runJob(context.Background(), retry, nil, f.profile, nil, nil, f.store, f.job(t, false)) {
						t.Fatalf("permitted retry did not finish: %+v", retry.reports)
					}
					watch.Check()
					if len(watch.Report().Changed) != 0 || !f.store.retains("files", f.targetID, f.oldFP) {
						t.Fatal("permitted retry did not establish its actual restored baseline")
					}
				}
			})
		}
	}
}

func TestFailedWrittenFilesNeverReplaceTrustedBaseline(t *testing.T) {
	for _, complete := range []bool{false, true} {
		t.Run(map[bool]string{false: "failed", true: "complete"}[complete], func(t *testing.T) {
			f := newManagedAccessFixture(t)
			watch := f.store.Files()
			before := watch.files[f.keyPath]
			watchBytes := f.stateBytes(t, filepath.Join("state", managedFilesStateName))
			payload, err := json.Marshal(jobFiles{Connector: "files", TargetID: f.targetID, Fingerprint: f.newFP})
			if err != nil {
				t.Fatal(err)
			}
			done := runWatched(f.profile, f.store, Job{Kind: KindConnectorRollback, Payload: payload}, func(profile connector.LocalOpsConfig) (bool, bool) {
				if err := f.root.WriteFile("tls.key", []byte("public partial-write marker"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := f.root.Chmod("tls.key", 0o400); err != nil {
					t.Fatal(err)
				}
				profile.Written([]string{f.certPath, f.keyPath})
				return complete, complete
			})
			if done != complete {
				t.Fatal("job completion result changed")
			}
			if !complete {
				if watch.files[f.keyPath] != before || !bytes.Equal(watchBytes, f.stateBytes(t, filepath.Join("state", managedFilesStateName))) {
					t.Error("a failed partial write replaced trusted ownership/content metadata")
				}
				watch.Check()
				if len(watch.Report().Changed) == 0 {
					t.Error("failed partial write disappeared from drift")
				}
			} else {
				if watch.files[f.keyPath] == before {
					t.Error("a successful delivery did not record its actual metadata")
				}
				watch.Check()
				if len(watch.Report().Changed) != 0 {
					t.Error("successful delivery was reported as drift")
				}
			}
		})
	}
}

func TestManagedAccessRestorationAggregatesErrorsAndAllowsMissingFiles(t *testing.T) {
	f := newManagedAccessFixture(t)
	watch := f.store.Files()
	first, second := errors.New("first permission refusal"), errors.New("second permission refusal")
	watch.restore = func(_ connector.LocalOpsConfig, path string, _ managedFile) error {
		if path == f.certPath {
			return first
		}
		return second
	}
	if err := watch.reapplyAccess(f.profile, f.targetID, true); !errors.Is(err, first) || !errors.Is(err, second) {
		t.Fatalf("lost an access failure: %v", err)
	}
	watch.restore = func(connector.LocalOpsConfig, string, managedFile) error { return os.ErrNotExist }
	if err := watch.reapplyAccess(f.profile, f.targetID, true); err != nil {
		t.Fatalf("missing files must still be recreated by rollback: %v", err)
	}
	if err := watch.reapplyAccess(f.profile, f.targetID, false); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing files after delivery must fail restoration: %v", err)
	}
}
