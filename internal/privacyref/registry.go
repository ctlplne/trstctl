// SPDX-License-Identifier: BUSL-1.1

package privacyref

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// KeySize is the length of a tenant's reference key.
const KeySize = 32

// Key is one tenant's reference key.
//
// A tenant registered before keyed references existed has Legacy set and no
// Secret: its references stay the unkeyed digest (N0220).
type Key struct {
	Secret []byte
	Legacy bool
}

// Loader returns a tenant's key from durable state, creating it for a tenant
// that has none. The control plane registers one when it opens its database
// and deployment key.
type Loader func(tenantID string) (Key, error)

// refreshAfter bounds how long a served process acts on a key it read. A
// tenant's key changes only when the tenant is offboarded and the same ID is
// registered again; a replica that did not see that re-reads the key within
// this window.
const refreshAfter = 30 * time.Second

type cachedKey struct {
	key      Key
	loadedAt time.Time
}

// Registry resolves tenants to reference keys. The process uses one (std);
// tests build their own to exercise loading.
type Registry struct {
	mu      sync.Mutex
	keys    map[string]cachedKey
	loaders map[int]Loader
	nextID  int
	strict  bool
	now     func() time.Time
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{keys: map[string]cachedKey{}, loaders: map[int]Loader{}, now: time.Now}
}

var std = NewRegistry()

// RegisterLoader adds a key source to the process registry and returns the
// function that removes it.
func RegisterLoader(load Loader) (unregister func()) { return std.RegisterLoader(load) }

// Strict puts the process registry in served mode: a reference needs a key
// read from durable state, and a cached key is re-read after refreshAfter.
// The control-plane binary calls it once at start.
//
// Without it (tests, tools with no database) a tenant with no loadable key
// gets a random key that lasts for the process, so every reference computed
// in that process agrees. A test process often runs several databases that
// reuse tenant IDs; a key that stays fixed keeps a reference computed by the
// test equal to the one computed by the code under test.
func Strict() { std.Strict() }

// Forget drops a tenant's cached key so the next reference reads it again.
// The control plane calls it when a tenant is offboarded. It does nothing
// outside served mode.
func Forget(tenantID string) { std.Forget(tenantID) }

// RegisterLoader adds a key source and returns the function that removes it.
func (r *Registry) RegisterLoader(load Loader) (unregister func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := r.nextID
	r.nextID++
	r.loaders[id] = load
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		delete(r.loaders, id)
	}
}

// Strict puts the registry in served mode.
func (r *Registry) Strict() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.strict = true
}

// Forget drops a tenant's cached key in served mode.
func (r *Registry) Forget(tenantID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.strict {
		delete(r.keys, tenantID)
	}
}

// keyFor returns the tenant's key, loading it on first use.
//
// In served mode it panics when no key can be read. A reference computed
// under a wrong or missing key would be written to durable state and match
// nothing afterwards: a token revocation by subject would revoke no token,
// and nothing would report it. Failing the operation is the safe outcome. The
// cause is a database that cannot be read, which fails the surrounding
// operation in any case.
func (r *Registry) keyFor(tenantID string) Key {
	r.mu.Lock()
	entry, cached := r.keys[tenantID]
	if cached && (!r.strict || r.now().Sub(entry.loadedAt) < refreshAfter) {
		r.mu.Unlock()
		return entry.key
	}
	loaders := make([]Loader, 0, len(r.loaders))
	for _, load := range r.loaders {
		loaders = append(loaders, load)
	}
	r.mu.Unlock()

	// Loading runs unlocked: it reads the database, and one slow tenant must
	// not hold every other tenant's references. Two loads of one tenant agree,
	// because the first database row wins and both read it back.
	var errs []error
	for _, load := range loaders {
		key, err := load(tenantID)
		if err == nil && !key.Legacy && len(key.Secret) != KeySize {
			err = errors.New("privacyref: a loaded key has the wrong length")
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		return r.keep(tenantID, key, cached)
	}
	if cached {
		// A key already read stays in use while the database cannot be read.
		return entry.key
	}
	r.mu.Lock()
	strict := r.strict
	r.mu.Unlock()
	if !strict {
		secret, err := crypto.RandomBytes(KeySize)
		if err != nil {
			panic(fmt.Sprintf("privacyref: no random source for a process reference key: %v", err))
		}
		return r.keep(tenantID, Key{Secret: secret}, false)
	}
	if len(errs) == 0 {
		errs = append(errs, errors.New("no key source is registered"))
	}
	panic(fmt.Sprintf("privacyref: no reference key for tenant %s: %v", tenantID, errors.Join(errs...)))
}

// keep records key for the tenant and returns the key in effect. A refresh
// replaces the cached key; a first load keeps whichever key was recorded
// first, so two goroutines never act on different keys for one tenant.
func (r *Registry) keep(tenantID string, key Key, refresh bool) Key {
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.keys[tenantID]; ok && (!refresh || !r.strict) {
		return existing.key
	}
	r.keys[tenantID] = cachedKey{key: key, loadedAt: r.now()}
	return key
}
