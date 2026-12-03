// SPDX-License-Identifier: BUSL-1.1
package windependents

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func withConfigIdentity(t *testing.T, id string) {
	t.Helper()
	configKeyMu.Lock()
	oldID, oldKey := configIdentity, configKey
	configIdentity = func() ([]byte, bool) { return []byte(id), true }
	configKey = nil
	configKeyMu.Unlock()
	t.Cleanup(func() {
		configKeyMu.Lock()
		if configKey != nil {
			configKey.Destroy()
		}
		configIdentity, configKey = oldID, oldKey
		configKeyMu.Unlock()
	})
}

// C0422: the reported digest is keyed by the host, so it cannot be recomputed
// off-host from a guessed configuration, and it is not a plain SHA-256.
func TestC0422ConfigurationDigestIsHostKeyed(t *testing.T) {
	fields := [][]byte{[]byte("low-entropy-secret")}
	withConfigIdentity(t, "host-a")
	a1 := serviceConfigurationHash("svc", "S-1-5-18", []uint32{1}, fields)
	a2 := serviceConfigurationHash("svc", "S-1-5-18", []uint32{1}, fields)
	if a1 != a2 {
		t.Fatal("digest is not stable on one host")
	}
	withConfigIdentity(t, "host-b")
	if b := serviceConfigurationHash("svc", "S-1-5-18", []uint32{1}, fields); b == a1 {
		t.Fatal("two hosts produce the same digest, so it is not keyed")
	}
	// An unkeyed guess over the same framed input must not reproduce it.
	plain := sha256.Sum256([]byte("trstctl/windows-service/config/v2svcS-1-5-18low-entropy-secret"))
	if hex.EncodeToString(plain[:]) == a1 {
		t.Fatal("digest equals a plain SHA-256")
	}
}

func TestC0422PoolDigestIsHostKeyed(t *testing.T) {
	digest := func() string {
		b, err := newPoolHashBuffer()
		if err != nil {
			t.Fatal(err)
		}
		defer b.destroy()
		if err := b.field([]byte("pool-env-secret")); err != nil {
			t.Fatal(err)
		}
		return b.digest()
	}
	withConfigIdentity(t, "host-a")
	a := digest()
	withConfigIdentity(t, "host-b")
	if digest() == a {
		t.Fatal("pool digest does not depend on the host key")
	}
}
