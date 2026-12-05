// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"bytes"
	"errors"
	"os"
	"testing"
)

// Receipts outlive the signer process: a host may ask for one long after the
// certificate was issued.
func TestTenantReceiptsPersistBesideTheKeystore(t *testing.T) {
	const tenant = "7c1f0a52-3b1e-4f0e-9a51-3f6d2c8e4b10"
	dir := t.TempDir()
	digest := bytes.Repeat([]byte{0x42}, 32)

	first := &tenantReceipts{dir: dir, memory: map[string][]byte{}}
	if err := first.keep(tenant, digest, []byte(`{"n":1}`)); err != nil {
		t.Fatal(err)
	}
	// A second approval of the same body replaces the first receipt.
	if err := first.keep(tenant, digest, []byte(`{"n":2}`)); err != nil {
		t.Fatal(err)
	}
	reopened := &tenantReceipts{dir: dir, memory: map[string][]byte{}}
	got, err := reopened.read(tenant, digest)
	if err != nil || string(got) != `{"n":2}` {
		t.Fatalf("read after reopen = %q, %v", got, err)
	}
	if _, err := reopened.read("0d9b6c1e-58a4-4a6d-b0a7-91b1f0e7c2aa", digest); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("another tenant's read: err = %v, want not found", err)
	}

	memory := newTenantReceipts(nil)
	if err := memory.keep(tenant, digest, []byte(`{"n":3}`)); err != nil {
		t.Fatal(err)
	}
	if got, err := memory.read(tenant, digest); err != nil || string(got) != `{"n":3}` {
		t.Fatalf("memory read = %q, %v", got, err)
	}
}
