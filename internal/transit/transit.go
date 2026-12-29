// SPDX-License-Identifier: BUSL-1.1

// Package transit is encryption-as-a-service (S18.1, F66): applications encrypt,
// decrypt, sign, verify, HMAC, and rewrap via named keys held behind the crypto
// boundary — without ever holding the key. Keys are versioned and rotatable
// (rewrap upgrades a ciphertext to the latest version), non-exportable (no method
// returns key bytes), tenant-scoped (AN-1), and audited (AN-2). All crypto routes
// through internal/crypto (AN-3); key material is []byte and never logged (AN-8).
package transit

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// Kind is a transit key type.
type Kind string

const (
	KindAEAD Kind = "aead"
	KindHMAC Kind = "hmac"
	KindSign Kind = "sign"
)

// ErrKeyNotFound means the tenant's keyring holds no key of the given name,
// because it was never created or has been deleted.
var ErrKeyNotFound = errors.New("transit: no such key")

func absentKey(name string) error {
	return keyMiss{msg: fmt.Sprintf("transit: key %q does not exist", name), cause: ErrKeyNotFound}
}

// noKey explains a missing key, and says so when the ring still holds the
// record of its deletion. The caller holds k.mu.
func (k *Keyring) noKey(name string) error {
	for _, f := range k.retired {
		if f.Action == FactDeleted && f.Key == name {
			return keyMiss{msg: fmt.Sprintf("transit: key %q was deleted", name), cause: ErrKeyNotFound}
		}
	}
	return keyMiss{msg: fmt.Sprintf("transit: key %q does not exist", name), cause: ErrKeyNotFound}
}

// ErrKeyringLimit means a tenant's transit keyring reached a bounded resource
// limit. Existing versions remain readable and usable.
var ErrKeyringLimit = errors.New("transit: keyring resource limit reached")

const (
	maxTransitKeyNameBytes    = 128
	maxTransitKeysPerTenant   = 64
	maxTransitVersionsPerKey  = 32
	maxTransitSigningVersions = 64
	// maxTransitVersionHistory bounds a key's version numbers, retained or
	// trimmed (C0104). Trimmed versions keep only an empty slot, so this is
	// what lets a key keep rotating within the retained-version limit.
	maxTransitVersionHistory = 4096
	// maxTransitLoadSigningVersions is how many retained signing versions a
	// stored keyring may hold and still open. It is above the creation limit
	// so a keyring saved before the limits existed opens and can be trimmed
	// back under them; creating and rotating stay refused until it is.
	maxTransitLoadSigningVersions = 4 * maxTransitSigningVersions
	// maxTransitRetiredFacts bounds the trim and delete facts a keyring holds
	// until the event log records them.
	maxTransitRetiredFacts = 64
)

func validTransitKeyName(name string) bool {
	if len(name) == 0 || len(name) > maxTransitKeyNameBytes {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		if i > 0 && (c == '-' || c == '_' || c == '.' || c == '/') {
			continue
		}
		return false
	}
	return true
}

func (k *Keyring) signingVersionCount() int {
	count := 0
	for _, key := range k.keys {
		if key.kind == KindSign {
			count += key.retained()
		}
	}
	return count
}

// Keyring holds a tenant's named transit keys.
type Keyring struct {
	tenantID string
	audit    auditsink.Auditor
	mu       sync.Mutex
	keys     map[string]*namedKey
	// retired holds the trim and delete facts saved with the keyring that
	// the event log may not record yet (C0104). They are saved with the
	// keyring, so a fact whose append fails is appended by the next
	// reconcile, and pruned once the log holds them.
	retired []Fact
}

// Service is the served, tenant-scoped transit composition. It is deliberately a
// compile-time Go interface/adaptor pattern, like crypto.Signer or a JCA provider
// selected by construction; it is not an OpenSSL ENGINE-style runtime plugin and
// it never lets policy register or select crypto providers at runtime.
type Service struct {
	mu    sync.Mutex
	audit auditsink.Auditor
	rings map[string]*Keyring
	// persist is called after any mutation that creates key material, so a
	// restart between minting a key and the next checkpoint cannot lose it. It is
	// a field on the service rather than a duty of each caller: a handler that
	// forgets to save produces a key that works until the next restart and then
	// silently does not, which is the failure this whole mechanism exists to stop.
	persist func() error
	// shared, when set, keeps each tenant's keyring as a sealed row every
	// replica shares (A125), in place of persist.
	shared *sharedPersistence
	// facts, when set, records each create and rotate as a lifecycle fact in
	// the event log (A126).
	facts FactRecorder
}

// SetPersist installs the checkpoint invoked after a key is created or rotated.
func (s *Service) SetPersist(fn func() error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.persist = fn
}

func (s *Service) checkpoint() error {
	s.mu.Lock()
	fn := s.persist
	s.mu.Unlock()
	if fn == nil {
		return nil
	}
	return fn()
}

// KeyInfo is the key metadata returned by lifecycle operations. It never contains
// key bytes.
type KeyInfo struct {
	Name    string
	Kind    Kind
	Version int
	// MinAvailable is the oldest retained version; versions below it were
	// trimmed (C0104).
	MinAvailable int
}

// KeyVersionInfo is non-secret lifecycle metadata for one retained version.
// Current marks the version new operations use; old versions remain available
// so ciphertext created before a rotation can still be decrypted. FactID names
// the version's lifecycle fact in the event log (empty for a version saved
// before facts existed and not yet reconciled); Recorded says the log holds it.
type KeyVersionInfo struct {
	Version    int
	Current    bool
	FactID     string
	Recorded   bool
	RecordedAt time.Time
}

type namedKey struct {
	kind   Kind
	aead   [][]byte               // version (1-based) -> 32-byte key
	hmac   [][]byte               // version -> 32-byte key
	sign   []*crypto.LockedSigner // version -> signer
	facts  []string               // version -> lifecycle fact ID (A126)
	latest int
	// minAvailable is the oldest retained version (C0104); 0 means every
	// version from 1 is retained. A trim wipes the versions below it and
	// leaves empty slots, so version numbers never move.
	minAvailable int
	// pending is the version a not-yet-saved create or rotate added. Data
	// operations keep using the last saved version until commitPending runs,
	// so a rolled-back save never leaves ciphertext under a discarded version.
	pending int
}

// current returns the newest version that is safe to hand out new
// ciphertext, MACs or signatures under, or 0 when none is saved yet.
func (nk *namedKey) current() int {
	if nk.pending != 0 && nk.pending == nk.latest {
		return nk.latest - 1
	}
	return nk.latest
}

// floor is the oldest retained version.
func (nk *namedKey) floor() int {
	if nk.minAvailable < 1 {
		return 1
	}
	return nk.minAvailable
}

// retained is how many versions still hold material.
func (nk *namedKey) retained() int {
	if nk.latest < nk.floor() {
		return 0
	}
	return nk.latest - nk.floor() + 1
}

// New constructs a Keyring.
func New(tenantID string, audit auditsink.Auditor) *Keyring {
	if audit == nil {
		audit = auditsink.Nop{}
	}
	return &Keyring{tenantID: tenantID, audit: audit, keys: map[string]*namedKey{}}
}

// NewService constructs a tenant-scoped transit service.
func NewService(audit auditsink.Auditor) *Service {
	if audit == nil {
		audit = auditsink.Nop{}
	}
	return &Service{audit: audit, rings: map[string]*Keyring{}}
}

func (s *Service) ring(tenantID string) *Keyring {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rings == nil {
		s.rings = map[string]*Keyring{}
	}
	if k := s.rings[tenantID]; k != nil {
		return k
	}
	k := New(tenantID, s.audit)
	s.rings[tenantID] = k
	return k
}

// CreateKey creates a tenant-scoped key.
func (s *Service) CreateKey(ctx context.Context, tenantID, name string, kind Kind) (KeyInfo, error) {
	if p := s.sharedState(); p != nil {
		err := s.withSharedAdmission(ctx, p, tenantID, func(held context.Context) error {
			if err := s.mutateSharedAdmitted(held, p, tenantID, func(k *Keyring) (func(), error) {
				if err := k.createKeyStaged(held, name, kind); err != nil {
					return nil, err
				}
				return func() { k.discardUnpersistedKey(name) }, nil
			}); err != nil {
				return err
			}
			s.afterSave(held, tenantID, s.ring(tenantID), name, EventKeyCreated)
			return nil
		})
		if err != nil {
			return KeyInfo{}, err
		}
		return KeyInfo{Name: name, Kind: kind, Version: 1}, nil
	}
	k := s.ring(tenantID)
	if err := k.createKeyStaged(ctx, name, kind); err != nil {
		return KeyInfo{}, err
	}
	if err := s.checkpoint(); err != nil {
		// Roll the key back out of the ring (AUD-201 follow-up B3/V4). The
		// caller got an error, so the key must not stay silently usable: it
		// would encrypt until the next restart drops it, leaving ciphertext
		// nothing can ever decrypt — and a retry would report "key exists"
		// instead of succeeding.
		k.discardUnpersistedKey(name)
		return KeyInfo{}, fmt.Errorf("transit: persist keyring after create: %w", err)
	}
	k.commitPending()
	s.afterSave(ctx, tenantID, k, name, EventKeyCreated)
	return KeyInfo{Name: name, Kind: kind, Version: 1}, nil
}

// ListKeys returns only non-secret metadata for the tenant's current keyring.
// A read for an empty tenant does not allocate a ring or create mutable state.
func (s *Service) ListKeys(ctx context.Context, tenantID string) ([]KeyInfo, error) {
	if p := s.sharedState(); p != nil {
		var keys []KeyInfo
		err := s.readShared(ctx, p, tenantID, func(k *Keyring) error {
			if k != nil {
				keys = k.ListKeys()
			}
			return nil
		})
		if keys == nil {
			keys = []KeyInfo{}
		}
		return keys, err
	}
	s.mu.Lock()
	k := s.rings[tenantID]
	s.mu.Unlock()
	if k == nil {
		return []KeyInfo{}, nil
	}
	return k.ListKeys(), nil
}

// ListKeyVersions returns the complete metadata-only history for one tenant
// key, with whether the event log records each version's lifecycle fact.
func (s *Service) ListKeyVersions(ctx context.Context, tenantID, name string) (Kind, []KeyVersionInfo, error) {
	var k *Keyring
	var kind Kind
	var versions []KeyVersionInfo
	if p := s.sharedState(); p != nil {
		if err := s.readShared(ctx, p, tenantID, func(ring *Keyring) (err error) {
			if ring == nil {
				return absentKey(name)
			}
			kind, versions, err = ring.ListKeyVersions(name)
			return err
		}); err != nil {
			return "", nil, err
		}
	} else {
		s.mu.Lock()
		k = s.rings[tenantID]
		s.mu.Unlock()
		if k == nil {
			return "", nil, absentKey(name)
		}
		var err error
		kind, versions, err = k.ListKeyVersions(name)
		if err != nil {
			return "", nil, err
		}
	}
	rec := s.factRecorder()
	if rec == nil {
		return kind, versions, nil
	}
	ids := make([]string, 0, len(versions))
	for _, v := range versions {
		if v.FactID != "" {
			ids = append(ids, v.FactID)
		}
	}
	if len(ids) == 0 {
		return kind, versions, nil
	}
	recorded, err := rec.Recorded(ctx, tenantID, ids)
	if err != nil {
		return "", nil, fmt.Errorf("transit: read recorded facts: %w", err)
	}
	for i := range versions {
		if at, ok := recorded[versions[i].FactID]; ok && versions[i].FactID != "" {
			versions[i].Recorded, versions[i].RecordedAt = true, at
		}
	}
	return kind, versions, nil
}

// Rotate adds a new version to a tenant-scoped key.
func (s *Service) Rotate(ctx context.Context, tenantID, name string) (KeyInfo, error) {
	if p := s.sharedState(); p != nil {
		var info KeyInfo
		err := s.withSharedAdmission(ctx, p, tenantID, func(held context.Context) error {
			if err := s.mutateSharedAdmitted(held, p, tenantID, func(k *Keyring) (func(), error) {
				version, err := k.rotateStaged(held, name)
				if err != nil {
					return nil, err
				}
				undo := func() { k.discardUnpersistedVersion(name, version) }
				kind, err := k.Kind(name)
				if err != nil {
					undo()
					return nil, err
				}
				info = KeyInfo{Name: name, Kind: kind, Version: version}
				return undo, nil
			}); err != nil {
				return err
			}
			s.afterSave(held, tenantID, s.ring(tenantID), name, EventKeyRotated)
			return nil
		})
		if err != nil {
			return KeyInfo{}, err
		}
		return info, nil
	}
	k := s.ring(tenantID)
	version, err := k.rotateStaged(ctx, name)
	if err != nil {
		return KeyInfo{}, err
	}
	kind, err := k.Kind(name)
	if err != nil {
		return KeyInfo{}, err
	}
	if err := s.checkpoint(); err != nil {
		// Same rollback contract as CreateKey: the new version would produce
		// ciphertext that does not survive a restart.
		k.discardUnpersistedVersion(name, version)
		return KeyInfo{}, fmt.Errorf("transit: persist keyring after rotate: %w", err)
	}
	k.commitPending()
	s.afterSave(ctx, tenantID, k, name, EventKeyRotated)
	return KeyInfo{Name: name, Kind: kind, Version: version}, nil
}

func (s *Service) Encrypt(ctx context.Context, tenantID, name string, plaintext, aad []byte) (out string, err error) {
	err = s.withRing(ctx, tenantID, func(k *Keyring) (err error) {
		out, err = k.Encrypt(ctx, name, plaintext, aad)
		return err
	})
	return out, err
}

func (s *Service) Decrypt(ctx context.Context, tenantID, name, ciphertext string, aad []byte) (out []byte, err error) {
	err = s.withRing(ctx, tenantID, func(k *Keyring) (err error) {
		out, err = k.Decrypt(ctx, name, ciphertext, aad)
		return err
	})
	return out, err
}

func (s *Service) Rewrap(ctx context.Context, tenantID, name, ciphertext string, aad []byte) (out string, err error) {
	err = s.withRing(ctx, tenantID, func(k *Keyring) (err error) {
		out, err = k.Rewrap(ctx, name, ciphertext, aad)
		return err
	})
	return out, err
}

func (s *Service) HMAC(ctx context.Context, tenantID, name string, data []byte) (out []byte, err error) {
	err = s.withRing(ctx, tenantID, func(k *Keyring) (err error) {
		out, err = k.HMAC(ctx, name, data)
		return err
	})
	return out, err
}

func (s *Service) Sign(ctx context.Context, tenantID, name string, message []byte) (sig, pubDER []byte, err error) {
	err = s.withRing(ctx, tenantID, func(k *Keyring) (err error) {
		sig, pubDER, err = k.Sign(ctx, name, message)
		return err
	})
	return sig, pubDER, err
}

func (s *Service) Verify(ctx context.Context, tenantID string, message, sig, pubDER []byte) error {
	if s.sharedState() != nil {
		return s.withRing(ctx, tenantID, func(k *Keyring) error {
			return k.Verify(ctx, message, sig, pubDER)
		})
	}
	return s.ring(tenantID).Verify(ctx, message, sig, pubDER)
}

// VerifyNamed checks both the signature and that its public key belongs to a
// retained version of the requested tenant key. Vault's named verify route must
// not treat an arbitrary valid signature as proof for another key or tenant.
func (s *Service) VerifyNamed(ctx context.Context, tenantID, name string, message, sig, pubDER []byte) error {
	if s.sharedState() != nil {
		return s.withRing(ctx, tenantID, func(k *Keyring) error {
			return k.VerifyNamed(ctx, name, message, sig, pubDER)
		})
	}
	s.mu.Lock()
	k := s.rings[tenantID]
	s.mu.Unlock()
	if k == nil {
		return fmt.Errorf("transit: unknown signing key %q", name)
	}
	return k.VerifyNamed(ctx, name, message, sig, pubDER)
}

// Destroy zeroizes every tenant keyring. A shared keyring reloads each
// tenant's row on its next use.
func (s *Service) Destroy() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.rings {
		k.Destroy()
	}
	s.rings = map[string]*Keyring{}
	if s.shared != nil {
		s.shared.mu.Lock()
		s.shared.tenants = map[string]*tenantSync{}
		s.shared.mu.Unlock()
	}
}

// CreateKey creates a named key of the given kind with an initial version.
func (k *Keyring) CreateKey(ctx context.Context, name string, kind Kind) error {
	return k.createKey(ctx, name, kind, false)
}

// createKeyStaged creates a key that stays unusable for data operations until
// commitPending runs after its save succeeds.
func (k *Keyring) createKeyStaged(ctx context.Context, name string, kind Kind) error {
	return k.createKey(ctx, name, kind, true)
}

func (k *Keyring) createKey(ctx context.Context, name string, kind Kind, stage bool) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !validTransitKeyName(name) || len(k.keys) >= maxTransitKeysPerTenant ||
		(kind == KindSign && k.signingVersionCount() >= maxTransitSigningVersions) {
		return ErrKeyringLimit
	}
	if _, ok := k.keys[name]; ok {
		return fmt.Errorf("transit: key %q exists", name)
	}
	factID, err := newFactID()
	if err != nil {
		return err
	}
	nk := &namedKey{kind: kind, latest: 1, facts: []string{"", factID}}
	if stage {
		nk.pending = 1
	}
	switch kind {
	case KindAEAD:
		key, err := crypto.RandomBytes(32)
		if err != nil {
			return err
		}
		nk.aead = [][]byte{nil, key}
	case KindHMAC:
		key, err := crypto.RandomBytes(32)
		if err != nil {
			return err
		}
		nk.hmac = [][]byte{nil, key}
	case KindSign:
		s, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
		if err != nil {
			return err
		}
		nk.sign = []*crypto.LockedSigner{nil, s}
	default:
		return fmt.Errorf("transit: unknown kind %q: the kinds are aead, hmac and sign", kind)
	}
	k.keys[name] = nk
	return nil
}

// discardUnpersistedKey rolls a freshly created key back out of the ring after
// a failed checkpoint, wiping its material (AN-8). It only removes a key that
// is still at version 1: if a concurrent Rotate advanced it, that rotation's
// own checkpoint verdict governs the newer state, and a successful one has
// already persisted the key.
func (k *Keyring) discardUnpersistedKey(name string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	nk, ok := k.keys[name]
	if !ok || nk.latest != 1 {
		return
	}
	for _, b := range nk.aead {
		secret.Wipe(b)
	}
	for _, b := range nk.hmac {
		secret.Wipe(b)
	}
	for _, s := range nk.sign {
		if s != nil {
			s.Destroy()
		}
	}
	delete(k.keys, name)
}

// discardUnpersistedVersion rolls one failed-checkpoint rotation back, wiping
// the dropped version's material. It only acts when the named version is still
// the latest — a concurrent later rotation owns the newer state.
func (k *Keyring) discardUnpersistedVersion(name string, version int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	nk, ok := k.keys[name]
	if !ok || nk.latest != version || version <= 1 {
		return
	}
	switch nk.kind {
	case KindAEAD:
		if len(nk.aead) == version+1 {
			secret.Wipe(nk.aead[version])
			nk.aead = nk.aead[:version]
		}
	case KindHMAC:
		if len(nk.hmac) == version+1 {
			secret.Wipe(nk.hmac[version])
			nk.hmac = nk.hmac[:version]
		}
	case KindSign:
		if len(nk.sign) == version+1 {
			if s := nk.sign[version]; s != nil {
				s.Destroy()
			}
			nk.sign = nk.sign[:version]
		}
	}
	if len(nk.facts) == version+1 {
		nk.facts = nk.facts[:version]
	}
	nk.latest--
	nk.pending = 0
}

// Kind reports a key's kind.
func (k *Keyring) Kind(name string) (Kind, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	nk, ok := k.keys[name]
	if !ok {
		return "", k.noKey(name)
	}
	return nk.kind, nil
}

// ListKeys projects stable metadata without exposing key bytes. Sorting makes
// API responses and operator evidence deterministic across process restores.
func (k *Keyring) ListKeys() []KeyInfo {
	k.mu.Lock()
	defer k.mu.Unlock()
	items := make([]KeyInfo, 0, len(k.keys))
	for name, key := range k.keys {
		items = append(items, KeyInfo{Name: name, Kind: key.kind, Version: key.latest, MinAvailable: key.floor()})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
	return items
}

// ListKeyVersions returns the retained versions' metadata, oldest first,
// without copying or exposing any held key bytes. Trimmed versions are gone.
func (k *Keyring) ListKeyVersions(name string) (Kind, []KeyVersionInfo, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	nk, ok := k.keys[name]
	if !ok {
		return "", nil, k.noKey(name)
	}
	versions := make([]KeyVersionInfo, 0, nk.retained())
	for version := nk.floor(); version <= nk.latest; version++ {
		info := KeyVersionInfo{Version: version, Current: version == nk.latest}
		if version < len(nk.facts) {
			info.FactID = nk.facts[version]
		}
		versions = append(versions, info)
	}
	return nk.kind, versions, nil
}

// Rotate adds a new version to a key and returns the new version number.
func (k *Keyring) Rotate(ctx context.Context, name string) (int, error) {
	return k.rotate(ctx, name, false)
}

// rotateStaged adds a version that data operations do not use until
// commitPending runs after the save succeeds.
func (k *Keyring) rotateStaged(ctx context.Context, name string) (int, error) {
	return k.rotate(ctx, name, true)
}

// commitPending promotes every staged version once its save has succeeded.
func (k *Keyring) commitPending() {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, nk := range k.keys {
		nk.pending = 0
	}
}

func (k *Keyring) rotate(ctx context.Context, name string, stage bool) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	nk, ok := k.keys[name]
	if !ok {
		return 0, k.noKey(name)
	}
	if nk.retained() >= maxTransitVersionsPerKey || nk.latest >= maxTransitVersionHistory ||
		(nk.kind == KindSign && k.signingVersionCount() >= maxTransitSigningVersions) {
		return 0, ErrKeyringLimit
	}
	factID, err := newFactID()
	if err != nil {
		return 0, err
	}
	switch nk.kind {
	case KindAEAD:
		key, err := crypto.RandomBytes(32)
		if err != nil {
			return 0, err
		}
		nk.aead = append(nk.aead, key)
	case KindHMAC:
		key, err := crypto.RandomBytes(32)
		if err != nil {
			return 0, err
		}
		nk.hmac = append(nk.hmac, key)
	case KindSign:
		s, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
		if err != nil {
			return 0, err
		}
		nk.sign = append(nk.sign, s)
	}
	nk.padFacts()
	nk.facts = append(nk.facts, factID)
	nk.latest++
	if stage {
		nk.pending = nk.latest
	}
	return nk.latest, nil
}

func (k *Keyring) aad(name string, extra []byte) []byte {
	return append([]byte(k.tenantID+"|"+name+"|"), extra...)
}

// Encrypt encrypts plaintext under the latest version of the named AEAD key.
func (k *Keyring) Encrypt(ctx context.Context, name string, plaintext, aad []byte) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	nk, ok := k.keys[name]
	if !ok {
		return "", k.noKey(name)
	}
	if nk.kind != KindAEAD {
		return "", missf("transit: %q is not an AEAD key", name)
	}
	ver := nk.current()
	if ver < 1 {
		return "", missf("transit: %q is not an AEAD key", name)
	}
	ct, err := crypto.AESGCMSeal(nk.aead[ver], plaintext, k.aad(name, aad))
	if err != nil {
		return "", err
	}
	if err := k.event(ctx, "transit.encrypt", name); err != nil {
		return "", err
	}
	return fmt.Sprintf("trv:%d:%s", ver, base64.RawStdEncoding.EncodeToString(ct)), nil
}

// Decrypt decrypts a ciphertext (any version of the named key).
func (k *Keyring) Decrypt(ctx context.Context, name, ciphertext string, aad []byte) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	nk, ok := k.keys[name]
	if !ok {
		return nil, k.noKey(name)
	}
	if nk.kind != KindAEAD {
		return nil, missf("transit: %q is not an AEAD key", name)
	}
	ver, ct, err := parseCT(ciphertext)
	if err != nil {
		return nil, err
	}
	if ver < 1 || ver >= len(nk.aead) {
		return nil, missf("transit: unknown key version %d", ver)
	}
	if ver < nk.floor() || nk.aead[ver] == nil {
		return nil, fmt.Errorf("transit: key version %d was trimmed", ver)
	}
	pt, err := crypto.AESGCMOpen(nk.aead[ver], ct, k.aad(name, aad))
	if err != nil {
		return nil, err
	}
	if err := k.event(ctx, "transit.decrypt", name); err != nil {
		secret.Wipe(pt)
		return nil, err
	}
	return pt, nil
}

// Rewrap decrypts a ciphertext and re-encrypts it under the latest version.
func (k *Keyring) Rewrap(ctx context.Context, name, ciphertext string, aad []byte) (string, error) {
	pt, err := k.Decrypt(ctx, name, ciphertext, aad)
	if err != nil {
		return "", err
	}
	// Move the intermediate plaintext into a locked, non-dumpable buffer (AN-8)
	// for the duration of the re-encryption, then wipe the heap copy Decrypt
	// returned. This minimizes the window in which recovered plaintext lives in
	// ordinary heap memory during a rewrap (VDEC re-protection embodiment;
	// claim 5). The AEAD open itself allocates internally, so the window is
	// bounded rather than eliminated at this layer.
	buf, err := secret.NewFrom(pt)
	secret.Wipe(pt)
	if err != nil {
		return "", err
	}
	defer buf.Destroy()
	out, err := k.Encrypt(ctx, name, buf.Bytes(), aad)
	if err == nil {
		if err := k.event(ctx, "transit.rewrap", name); err != nil {
			return "", err
		}
	}
	return out, err
}

// HMAC returns HMAC-SHA256 of data under the latest version of the named HMAC key.
func (k *Keyring) HMAC(ctx context.Context, name string, data []byte) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	nk, ok := k.keys[name]
	if !ok {
		return nil, k.noKey(name)
	}
	if nk.kind != KindHMAC {
		return nil, missf("transit: %q is not an HMAC key", name)
	}
	ver := nk.current()
	if ver < 1 {
		return nil, missf("transit: %q is not an HMAC key", name)
	}
	mac := crypto.HMACSHA256(nk.hmac[ver], data)
	if err := k.event(ctx, "transit.hmac", name); err != nil {
		secret.Wipe(mac)
		return nil, err
	}
	return mac, nil
}

// Sign signs message under the latest version of the named signing key and returns
// the signature and the public key (for Verify).
func (k *Keyring) Sign(ctx context.Context, name string, message []byte) (sig, pubDER []byte, err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	nk, ok := k.keys[name]
	if !ok {
		return nil, nil, k.noKey(name)
	}
	if nk.kind != KindSign {
		return nil, nil, missf("transit: %q is not a signing key", name)
	}
	ver := nk.current()
	if ver < 1 {
		return nil, nil, missf("transit: %q is not a signing key", name)
	}
	s := nk.sign[ver]
	sig, err = crypto.SignMessage(s, message)
	if err != nil {
		return nil, nil, err
	}
	if err := k.event(ctx, "transit.sign", name); err != nil {
		secret.Wipe(sig)
		return nil, nil, err
	}
	// The caller owns and may wipe its return buffer. Never hand out the
	// signer's cached public DER slice, even though its contents are public.
	return sig, bytes.Clone(s.Public().DER), nil
}

// Verify checks a transit signature.
func (k *Keyring) Verify(ctx context.Context, message, sig, pubDER []byte) error {
	err := crypto.VerifyMessage(pubDER, message, sig)
	if err != nil {
		return err
	}
	return k.event(ctx, "transit.verify", "signature")
}

// VerifyNamed accepts prior versions after rotation while rejecting a public
// key that was never held by this named key in this tenant.
func (k *Keyring) VerifyNamed(ctx context.Context, name string, message, sig, pubDER []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	nk, ok := k.keys[name]
	if !ok {
		return k.noKey(name)
	}
	if nk.kind != KindSign {
		return missf("transit: %q is not a signing key", name)
	}
	if nk.latest >= len(nk.sign) {
		return fmt.Errorf("transit: signing key %q has incomplete version history", name)
	}
	for version := nk.floor(); version <= nk.latest; version++ {
		signer := nk.sign[version]
		if signer == nil || !bytes.Equal(signer.Public().DER, pubDER) {
			continue
		}
		if err := crypto.VerifyMessage(pubDER, message, sig); err != nil {
			return err
		}
		return k.event(ctx, "transit.verify", name)
	}
	return missf("transit: signature key does not belong to %q", name)
}

// Destroy zeroizes every key byte and destroys locked signing keys. The keyring is
// unusable afterward except to create fresh keys.
func (k *Keyring) Destroy() {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, nk := range k.keys {
		for _, b := range nk.aead {
			secret.Wipe(b)
		}
		for _, b := range nk.hmac {
			secret.Wipe(b)
		}
		for _, s := range nk.sign {
			if s != nil {
				s.Destroy()
			}
		}
	}
	k.keys = map[string]*namedKey{}
	k.retired = nil
}

// CiphertextVersion reports the transit version encoded in a ciphertext.
func CiphertextVersion(ciphertext string) (int, error) {
	ver, _, err := parseCT(ciphertext)
	return ver, err
}

func (k *Keyring) event(ctx context.Context, ev, name string) error {
	// N0109: json.Marshal, not %q, so a key name with a control rune stays valid JSON.
	payload, err := json.Marshal(struct {
		Key string `json:"key"`
	}{name})
	if err != nil {
		return err
	}
	return auditsink.Emit(ctx, k.audit, nil, ev, k.tenantID, payload)
}

func parseCT(s string) (int, []byte, error) {
	parts := strings.SplitN(s, ":", 3)
	if len(parts) != 3 || parts[0] != "trv" {
		return 0, nil, fmt.Errorf("transit: malformed ciphertext")
	}
	ver, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, nil, fmt.Errorf("transit: bad version")
	}
	ct, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil {
		return 0, nil, fmt.Errorf("transit: bad ciphertext encoding")
	}
	return ver, ct, nil
}
