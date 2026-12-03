// SPDX-License-Identifier: BUSL-1.1
package windependents

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"hash"
	"sync"

	"trstctl.com/trstctl/internal/crypto/secret"
)

// Configuration digests cover private values (command-line arguments, pool
// environment variables, task actions). A plain SHA-256 of them would let anyone
// who can read the reported digest confirm a guess offline, so every digest is
// an HMAC-SHA-256 under a key bound to this host. The key is derived from the
// host identity, kept in a locked buffer and never leaves the process; the same
// host reproduces the same digest (change detection, rotation binding) and no
// other party can (C0422).
const configKeyLabel = "trstctl/windows-dependent-config-key/v1"

var (
	configKeyMu sync.Mutex
	configKey   *secret.Buffer
	// configIdentity yields the host identity bytes the key derives from. A
	// host that cannot supply one gets a per-process random key: digests then
	// only match within one run, which fails closed for a rotation across
	// restarts rather than falling back to an unkeyed digest.
	configIdentity = hostIdentity
)

func configMAC() hash.Hash {
	configKeyMu.Lock()
	defer configKeyMu.Unlock()
	if configKey == nil {
		identity, ok := configIdentity()
		if !ok || len(identity) == 0 {
			identity = make([]byte, 32)
			_, _ = rand.Read(identity)
		}
		derive := hmac.New(sha256.New, identity)
		_, _ = derive.Write([]byte(configKeyLabel))
		key := derive.Sum(nil)
		secret.Wipe(identity)
		held, err := secret.NewFrom(key)
		secret.Wipe(key)
		if err != nil {
			// Cannot hold a locked key: use a throwaway random MAC so no
			// digest verifies, rather than an unkeyed one.
			random := make([]byte, 32)
			_, _ = rand.Read(random)
			defer secret.Wipe(random)
			return hmac.New(sha256.New, random)
		}
		configKey = held
	}
	var mac hash.Hash
	_ = configKey.Use(func(key []byte) error {
		mac = hmac.New(sha256.New, key)
		return nil
	})
	return mac
}
