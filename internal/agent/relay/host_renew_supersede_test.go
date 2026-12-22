// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"bytes"
	"errors"
	"path/filepath"
	"strconv"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/crypto"
)

// A36 heal: a slot is released only when the control plane says its job has
// ended, whether or not that job's certificate was signed: nothing can resume
// an ended job, and rollback keeps its own copy of an installed key. An open
// job's slot and the current job's own slot keep the first-writer fence; a
// released target takes the next job's key.
func TestReleaseEndedHostRenewPendingWipesOnlyAnEndedJobsKey(t *testing.T) {
	state, err := relay.NewHostRollbackStore(filepath.Join(t.TempDir(), "rollback"), "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	binding := func(job int64) string { return crypto.SHA256Hex([]byte(strconv.FormatInt(job, 10))) }
	csr, key := []byte("csr-der"), []byte("-----BEGIN PRIVATE KEY-----\nunsigned\n-----END PRIVATE KEY-----\n")
	if err := state.RecordHostRenewKey("nginx", "target-a", 6, binding(6), csr, key); err != nil {
		t.Fatal(err)
	}
	// Another job is refused while job 6 holds the slot.
	if err := state.RecordHostRenewKey("nginx", "target-a", 11, binding(11), csr, key); !errors.Is(err, relay.ErrHostRollbackStateMismatch) {
		t.Fatalf("a second job took a held slot: %v", err)
	}
	// Only job 5 has ended: job 6 is still open.
	if released, err := state.ReleaseEndedHostRenewPending("nginx", "target-a", []int64{5}, 11); err != nil || released {
		t.Fatalf("an open job's key was released: %v %v", released, err)
	}
	// Job 6 resuming is never told to drop its own key.
	if released, err := state.ReleaseEndedHostRenewPending("nginx", "target-a", []int64{9, 8, 7, 6}, 6); err != nil || released {
		t.Fatalf("the current job's own key was released: %v %v", released, err)
	}
	// Ended: 6 and the jobs it refused, 7 to 9. Job 6's key goes, though it
	// is not the newest ended job.
	if released, err := state.ReleaseEndedHostRenewPending("nginx", "target-a", []int64{9, 8, 7, 6}, 11); err != nil || !released {
		t.Fatalf("job 6's unsigned key was not released: %v %v", released, err)
	}
	if p, err := state.LoadHostRenewPending("nginx", "target-a", 6, binding(6)); err != nil || p != nil {
		t.Fatalf("the released key is still readable: %v", err)
	}
	if err := state.RecordHostRenewKey("nginx", "target-a", 11, binding(11), csr, key); err != nil {
		t.Fatalf("the next job could not take the released slot: %v", err)
	}
	// A signed key is held for its own job while that job is open.
	if err := state.RecordHostRenewCertificate("nginx", "target-a", 11, binding(11), []byte("cert"), nil, "fp-11"); err != nil {
		t.Fatal(err)
	}
	if released, err := state.ReleaseEndedHostRenewPending("nginx", "target-a", []int64{9, 8, 7, 6}, 12); err != nil || released {
		t.Fatalf("an open job's signed key was released: %v %v", released, err)
	}
	p, err := state.LoadHostRenewPending("nginx", "target-a", 11, binding(11))
	if err != nil || p == nil || !bytes.Equal(p.CertPEM, []byte("cert")) {
		t.Fatalf("the open job's signed slot changed: %v", err)
	}
	// Once job 11 has ended, the next renewal is not refused forever.
	if released, err := state.ReleaseEndedHostRenewPending("nginx", "target-a", []int64{11, 9, 8, 7, 6}, 12); err != nil || !released {
		t.Fatalf("an ended job's signed key was not released: %v %v", released, err)
	}
	if err := state.RecordHostRenewKey("nginx", "target-a", 12, binding(12), csr, key); err != nil {
		t.Fatalf("the next job could not take the slot of a signed job: %v", err)
	}
	// Nothing to release is not an error.
	if released, err := state.ReleaseEndedHostRenewPending("nginx", "target-b", []int64{6}, 7); err != nil || released {
		t.Fatalf("an empty target: %v %v", released, err)
	}
}

// A job whose identity left service (revoked or retired) frees the slot even
// when its certificate was signed: nothing may install that certificate, and
// the identity that serves the destination next must be able to renew there.
// Another job's record and the current job's own record stay.
func TestReleaseRetiredHostRenewPendingWipesARetiredJobsSignedKey(t *testing.T) {
	state, err := relay.NewHostRollbackStore(filepath.Join(t.TempDir(), "rollback"), "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	binding := func(job int64) string { return crypto.SHA256Hex([]byte(strconv.FormatInt(job, 10))) }
	csr, key := []byte("csr-der"), []byte("-----BEGIN PRIVATE KEY-----\nsigned\n-----END PRIVATE KEY-----\n")
	if err := state.RecordHostRenewKey("nginx", "target-a", 6, binding(6), csr, key); err != nil {
		t.Fatal(err)
	}
	if err := state.RecordHostRenewCertificate("nginx", "target-a", 6, binding(6), []byte("cert"), nil, "fp-6"); err != nil {
		t.Fatal(err)
	}
	// A list without job 6, and job 6 itself resuming, keep the record. A
	// retired identity's job can be missing from the ended list, which stops
	// below the target's oldest open job.
	if released, err := state.ReleaseRetiredHostRenewPending("nginx", "target-a", []int64{5, 4}, 11); err != nil || released {
		t.Fatalf("another identity's record was released: %v %v", released, err)
	}
	if released, err := state.ReleaseRetiredHostRenewPending("nginx", "target-a", []int64{6}, 6); err != nil || released {
		t.Fatalf("the current job's own record was released: %v %v", released, err)
	}
	// Job 6 belonged to a revoked identity: its signed record goes.
	if released, err := state.ReleaseRetiredHostRenewPending("nginx", "target-a", []int64{7, 6}, 11); err != nil || !released {
		t.Fatalf("the retired job's signed record was not released: %v %v", released, err)
	}
	if p, err := state.LoadHostRenewPending("nginx", "target-a", 6, binding(6)); err != nil || p != nil {
		t.Fatalf("the released record is still readable: %v", err)
	}
	if err := state.RecordHostRenewKey("nginx", "target-a", 11, binding(11), csr, key); err != nil {
		t.Fatalf("the next identity's job could not take the slot: %v", err)
	}
	if released, err := state.ReleaseRetiredHostRenewPending("nginx", "target-b", []int64{6}, 7); err != nil || released {
		t.Fatalf("an empty target: %v %v", released, err)
	}
}
