// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/crypto"
)

// A pending key that no job can use must not refuse every later renewal of its
// target, and the key must stay on the host: it may be the only copy of the key of a
// certificate somebody can still install.
func TestPendingHostKeyNoJobCanUseIsSetAsideNotLost(t *testing.T) {
	const (
		tenant    = "11111111-1111-1111-1111-111111111111"
		connector = "nginx"
		target    = "3f2a8d1c-5b7e-4c9a-8e21-6d4b0a9f7c13"
	)
	oldBinding, newBinding := strings.Repeat("a", 64), strings.Repeat("b", 64)
	ca, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer ca.Destroy()
	caDER, err := crypto.SelfSignedCACert(ca, "pending record CA", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	endsAt := time.Now().Add(24 * time.Hour)

	setUp := func(t *testing.T) (*relay.HostRollbackStore, string) {
		t.Helper()
		root := t.TempDir()
		store, err := relay.NewHostRollbackStore(root, tenant)
		if err != nil {
			t.Fatal(err)
		}
		name := crypto.SHA256Hex([]byte(tenant + "\x00" + connector + "\x00" + target))
		return store, filepath.Join(root, name+".renew")
	}
	asides := func(t *testing.T, record string) []string {
		t.Helper()
		found, err := filepath.Glob(record + ".set-aside-*")
		if err != nil {
			t.Fatal(err)
		}
		return found
	}

	t.Run("unreadable", func(t *testing.T) {
		store, record := setUp(t)
		if err := store.RecordHostRenewKey(connector, target, 5, oldBinding, []byte("CSR"), []byte("OLD-KEY")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(record, []byte("not sealed by this agent's key"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := store.LoadHostRenewPending(connector, target, 9, newBinding); err == nil {
			t.Fatal("an unreadable record was taken for the slot's own")
		}
		set, err := store.SetAsideHostRenewPending(connector, target, 9, time.Now())
		if err != nil || set == nil || set.Reason != "unreadable" {
			t.Fatalf("set aside = %+v, %v; want the unreadable record moved", set, err)
		}
		if kept := asides(t, record); len(kept) != 1 {
			t.Fatalf("%d set-aside files, want the record kept", len(kept))
		}
		if pending, err := store.LoadHostRenewPending(connector, target, 9, newBinding); err != nil || pending != nil {
			t.Fatalf("the slot after set aside = (%v, %v), want free", pending != nil, err)
		}
		if err := store.RecordHostRenewKey(connector, target, 9, newBinding, []byte("CSR"), []byte("NEW-KEY")); err != nil {
			t.Fatalf("the job could not take the freed slot: %v", err)
		}
	})

	t.Run("a certificate that can still be installed stays", func(t *testing.T) {
		store, record := setUp(t)
		if err := store.RecordHostRenewKey(connector, target, 5, oldBinding, []byte("CSR"), []byte("OLD-KEY")); err != nil {
			t.Fatal(err)
		}
		if err := store.RecordHostRenewCertificate(connector, target, 5, oldBinding, certPEM, nil, "sha256:old"); err != nil {
			t.Fatal(err)
		}
		if set, err := store.SetAsideHostRenewPending(connector, target, 9, time.Now()); err != nil || set != nil {
			t.Fatalf("set aside = %+v, %v; want a signed, valid certificate's key kept in the slot", set, err)
		}
		set, err := store.SetAsideHostRenewPending(connector, target, 9, endsAt.Add(time.Hour))
		if err != nil || set == nil || set.Reason != "expired" || set.JobID != 5 {
			t.Fatalf("after the certificate ended, set aside = %+v, %v; want job 5's record moved", set, err)
		}
		if len(asides(t, record)) != 1 {
			t.Fatal("the expired certificate's key was not kept")
		}
	})

	t.Run("the current job's own record stays", func(t *testing.T) {
		store, _ := setUp(t)
		if err := store.RecordHostRenewKey(connector, target, 9, newBinding, []byte("CSR"), []byte("KEY")); err != nil {
			t.Fatal(err)
		}
		if set, err := store.SetAsideHostRenewPending(connector, target, 9, time.Now().Add(240*time.Hour)); err != nil || set != nil {
			t.Fatalf("set aside = %+v, %v; want the job's own record left", set, err)
		}
	})

	t.Run("a key nothing was signed for", func(t *testing.T) {
		store, record := setUp(t)
		if err := store.RecordHostRenewKey(connector, target, 5, oldBinding, []byte("CSR"), []byte("OLD-KEY")); err != nil {
			t.Fatal(err)
		}
		if set, err := store.SetAsideHostRenewPending(connector, target, 9, time.Now()); err != nil || set != nil {
			t.Fatalf("set aside = %+v, %v; want a fresh key kept: its job may still resume", set, err)
		}
		set, err := store.SetAsideHostRenewPending(connector, target, 9, time.Now().Add(2*time.Hour))
		if err != nil || set == nil || set.Reason != "stale" {
			t.Fatalf("after two hours set aside = %+v, %v; want the stale key moved", set, err)
		}
		if err := store.PruneSetAsideHostRenewPending(time.Now().Add(2 * time.Hour)); err != nil || len(asides(t, record)) != 1 {
			t.Fatalf("a record set aside two hours ago was pruned (%v)", err)
		}
		if err := store.PruneSetAsideHostRenewPending(time.Now().Add(31 * 24 * time.Hour)); err != nil || len(asides(t, record)) != 0 {
			t.Fatalf("a record set aside a month ago was kept (%v)", err)
		}
	})

	t.Run("a fault of the moment is not a record that cannot be decoded", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root reads every file")
		}
		if runtime.GOOS == "windows" {
			t.Skip("a file mode does not keep the owner from reading a file on Windows")
		}
		for _, which := range []string{"the record", "the sealing key"} {
			store, record := setUp(t)
			if err := store.RecordHostRenewKey(connector, target, 5, oldBinding, []byte("CSR"), []byte("OLD-KEY")); err != nil {
				t.Fatal(err)
			}
			if err := store.RecordHostRenewCertificate(connector, target, 5, oldBinding, certPEM, nil, "sha256:old"); err != nil {
				t.Fatal(err)
			}
			hidden := record
			if which == "the sealing key" {
				keys, _ := filepath.Glob(filepath.Join(filepath.Dir(record), "*key*"))
				if len(keys) == 0 {
					t.Fatal("no sealing key file found")
				}
				hidden = keys[0]
			}
			info, err := os.Stat(hidden)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(hidden, 0); err != nil {
				t.Fatal(err)
			}
			set, err := store.SetAsideHostRenewPending(connector, target, 9, endsAt.Add(time.Hour))
			_ = os.Chmod(hidden, info.Mode())
			if err == nil || set != nil {
				t.Fatalf("%s unreadable for a moment: set aside = %+v, %v; want an error and the record in place", which, set, err)
			}
			if len(asides(t, record)) != 0 {
				t.Fatalf("%s unreadable for a moment, and a signed key was put aside", which)
			}
			if _, err := os.Stat(record); err != nil {
				t.Fatalf("the record is gone: %v", err)
			}
		}
	})
}
