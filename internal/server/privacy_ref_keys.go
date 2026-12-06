// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/privacyref"
	"trstctl.com/trstctl/internal/store"
)

// N0220: the control plane's source of per-tenant subject-reference keys.

// privacyRefKeyLabel binds the derivation to this one purpose. Changing it
// changes every keyed tenant's references.
const privacyRefKeyLabel = "trstctl.privacy.subject-ref-key.v2"

// privacyRefKeyLoadTimeout bounds one key read. A reference is computed in
// the middle of other work, so a database that does not answer fails that
// work instead of holding it.
const privacyRefKeyLoadTimeout = 10 * time.Second

// privacyRefDeriver is the part of the deployment key the derivation needs: a
// purpose-bound digest that is not the wrapping key and stays the same across
// deployment KEK rotations.
type privacyRefDeriver interface {
	DerivedDigest(label, material []byte) ([]byte, error)
}

var privacyRefAttached = struct {
	sync.Mutex
	stores map[*store.Store]struct{}
}{stores: map[*store.Store]struct{}{}}

// attachPrivacyRefKeys registers st and the deployment key as the source of
// tenant reference keys. A tenant's key is DerivedDigest(label, tenant || salt):
// the salt is a random value in the tenant's own database row and the digest
// key comes from the deployment key file, so neither a database backup nor the
// key file alone yields it. Attaching the same store again is a no-op.
func attachPrivacyRefKeys(st *store.Store, deployment sealKeyWrapper) {
	deriver, ok := deployment.(privacyRefDeriver)
	if st == nil || !ok {
		// No database, or a key that cannot derive (a test double): references
		// fall back to the process registry's own behavior, which in the served
		// binary is to refuse.
		return
	}
	privacyRefAttached.Lock()
	defer privacyRefAttached.Unlock()
	if _, done := privacyRefAttached.stores[st]; done {
		return
	}
	privacyRefAttached.stores[st] = struct{}{}
	privacyref.RegisterLoader(func(tenantID string) (privacyref.Key, error) {
		return loadPrivacyRefKey(st, deriver, tenantID)
	})
}

func loadPrivacyRefKey(st *store.Store, deriver privacyRefDeriver, tenantID string) (privacyref.Key, error) {
	candidate, err := crypto.RandomBytes(store.PrivacyRefSaltSize)
	if err != nil {
		return privacyref.Key{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), privacyRefKeyLoadTimeout)
	defer cancel()
	row, err := st.EnsureTenantPrivacyRefKey(ctx, tenantID, candidate)
	if err != nil {
		return privacyref.Key{}, err
	}
	if row.Scheme == store.PrivacyRefSchemeLegacy {
		return privacyref.Key{Legacy: true}, nil
	}
	material := make([]byte, 0, len(tenantID)+1+len(row.Salt))
	material = append(append(append(material, tenantID...), 0), row.Salt...)
	secret, err := deriver.DerivedDigest([]byte(privacyRefKeyLabel), material)
	if err != nil {
		return privacyref.Key{}, err
	}
	if len(secret) != privacyref.KeySize {
		return privacyref.Key{}, errors.New("server: the derived subject-reference key has the wrong length")
	}
	return privacyref.Key{Secret: secret}, nil
}
