//go:build linux

// SPDX-License-Identifier: BUSL-1.1

package tpm

import (
	"encoding/binary"
	"testing"
)

// fixedResponseTPM answers every command with one response code and no body.
type fixedResponseTPM struct {
	code     uint32
	commands int
	pending  []byte
}

func (f *fixedResponseTPM) Write(p []byte) (int, error) {
	f.commands++
	resp := make([]byte, 10)
	binary.BigEndian.PutUint16(resp[0:], 0x8001) // TPM_ST_NO_SESSIONS
	binary.BigEndian.PutUint32(resp[2:], 10)
	binary.BigEndian.PutUint32(resp[6:], f.code)
	f.pending = resp
	return len(p), nil
}

func (f *fixedResponseTPM) Read(p []byte) (int, error) {
	n := copy(p, f.pending)
	f.pending = f.pending[n:]
	return n, nil
}

func (f *fixedResponseTPM) Close() error { return nil }

// TestN0204RemovePersistentReportsAbsenceOnlyOnTheHandleAnswer: a zeroize or
// revoke may call the key gone only when the TPM says no object is at the
// handle. Any other failure of the presence read must be an error, so the
// operation is retried instead of journaled as done.
func TestN0204RemovePersistentReportsAbsenceOnlyOnTheHandleAnswer(t *testing.T) {
	const handle = "0x81010001"
	absent := &fixedResponseTPM{code: 0x18B} // TPM_RC_HANDLE, handle 1
	if err := (&goTPMDevice{rw: absent}).removePersistent(handle); err != nil {
		t.Fatalf("an absent handle must be the idempotent success: %v", err)
	}
	if absent.commands != 1 {
		t.Fatalf("an absent handle needs one read and no eviction, saw %d commands", absent.commands)
	}
	for name, code := range map[string]uint32{
		"lockout":       0x921, // TPM_RC_LOCKOUT
		"retry":         0x922, // TPM_RC_RETRY
		"failure":       0x101, // TPM_RC_FAILURE
		"bad parameter": 0x1C4, // TPM_RC_VALUE, parameter 1
	} {
		dev := &fixedResponseTPM{code: code}
		if err := (&goTPMDevice{rw: dev}).removePersistent(handle); err == nil {
			t.Fatalf("%s: the presence read failed for another reason, yet removal reported success", name)
		}
	}
}
