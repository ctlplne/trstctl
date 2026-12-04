// SPDX-License-Identifier: BUSL-1.1

package transit

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/fsatomic"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// The transit keyring used to live only in memory, so every key vanished on
// restart and anything encrypted with it became undecryptable — a data-loss bug
// wearing the costume of a cache. This file gives it durability with the same
// custody discipline the signer's keystore already uses: sealed under the
// deployment KEK at rest (AN-8), never written in the clear, and re-derived into
// locked memory on load.
//
// Key BYTES are sealed on disk rather than event-sourced. That is deliberate and
// matches internal/signing/keystore.go: an event log is replayable, exportable
// and auditable by design, which is precisely what secret material must not be.
// The lifecycle FACTS — a key was created, a key was rotated — are events under
// each version's fact ID, saved here beside the version's material (facts.go).

const (
	transitStateFile               = "transit-keyring.sealed"
	transitStateFormat             = "trstctl.transit.keyring.v1"
	maxTransitTenantPlaintextBytes = 4 << 20
	maxTransitTenantSealedBytes    = 5 << 20
	maxTransitCheckpointBytes      = 64 << 20
	// transitSealDomain separates these bytes from every other sealed artifact, so
	// a keyring blob cannot be opened as, say, a signer key even under the same KEK.
	transitSealDomain = "trstctl/transit-keyring"
)

// persistedKey is one named key's full version history. Versions are 1-based and
// dense, mirroring the in-memory representation; a version below MinAvailable
// was trimmed and keeps an empty slot (C0104).
type persistedKey struct {
	Kind         Kind     `json:"kind"`
	Latest       int      `json:"latest"`
	MinAvailable int      `json:"min_available,omitempty"`
	AEAD         [][]byte `json:"aead,omitempty"`
	HMAC         [][]byte `json:"hmac,omitempty"`
	// SignPKCS8 holds each signing version as PKCS#8 DER. LockedSigner is not
	// serializable, so the key is exported once here and re-locked on load.
	SignPKCS8 [][]byte `json:"sign_pkcs8,omitempty"`
	// Facts holds each version's lifecycle fact ID (A126), index 0 unused; a
	// keyring saved before facts existed has none.
	Facts []string `json:"facts,omitempty"`
}

type persistedState struct {
	Format string                             `json:"format"`
	Rings  map[string]map[string]persistedKey `json:"rings"`
	// Retired holds, by tenant, the trim and delete facts the event log may
	// not record yet (C0104).
	Retired map[string][]persistedFact `json:"retired,omitempty"`
}

// persistedFact is a trim or delete fact saved with the keyring until the
// event log records it.
type persistedFact struct {
	ID      string `json:"id"`
	Key     string `json:"key"`
	Kind    Kind   `json:"kind"`
	Version int    `json:"version"`
	Action  string `json:"action"`
}

func persistFacts(facts []Fact) []persistedFact {
	if len(facts) == 0 {
		return nil
	}
	out := make([]persistedFact, 0, len(facts))
	for _, f := range facts {
		out = append(out, persistedFact{ID: f.ID, Key: f.Key, Kind: f.Kind, Version: f.Version, Action: f.Action})
	}
	return out
}

// restoreRetired checks and rebuilds stored retirement facts.
func restoreRetired(stored []persistedFact) ([]Fact, error) {
	if len(stored) > maxTransitRetiredFacts {
		return nil, ErrKeyringLimit
	}
	out := make([]Fact, 0, len(stored))
	seen := map[string]bool{}
	for _, p := range stored {
		f := Fact{ID: p.ID, Key: p.Key, Kind: p.Kind, Version: p.Version, Action: p.Action}
		if !ValidFactID(f.ID) || seen[f.ID] || f.Key == "" || len(f.Key) > maxTransitKeyNameBytes || f.Version < 1 ||
			(f.Action != FactTrimmed && f.Action != FactDeleted) {
			return nil, errors.New("transit: a stored trim or delete fact is malformed")
		}
		switch f.Kind {
		case KindAEAD, KindHMAC, KindSign:
		default:
			return nil, errors.New("transit: a stored trim or delete fact has an unknown kind")
		}
		seen[f.ID] = true
		out = append(out, f)
	}
	return out, nil
}

// Store seals a transit keyring under the deployment KEK.
type Store struct {
	dir     string
	wrapper seal.KeyWrapper
	// mu serializes Save end to end — export through rename. Checkpoints run
	// outside Service.mu (Save re-acquires it), so two concurrent mutations
	// used to race their WriteFile/Rename pairs on one fixed temp path: the
	// staler snapshot could rename last and persist a keyring MISSING a key
	// whose creation had already returned success, or a truncating write could
	// land mid-rename and commit a torn sealed blob that Load refuses. Holding
	// mu across the whole Save means whichever checkpoint runs second re-exports
	// the current ring state, so the file that wins is never older than the last
	// acknowledged mutation (AUD-201 follow-up B1/V3).
	mu sync.Mutex
}

// NewStore returns a keyring store rooted at dir. A nil wrapper disables
// persistence entirely rather than writing key material in the clear.
func NewStore(dir string, wrapper seal.KeyWrapper) *Store {
	if strings.TrimSpace(dir) == "" || wrapper == nil {
		return nil
	}
	return &Store{dir: dir, wrapper: wrapper}
}

func (s *Store) path() string { return CheckpointPath(s.dir) }

// CheckpointPath is the sealed keyring checkpoint a keyring directory holds;
// a deployment KEK rotation re-wraps it in place (A198).
func CheckpointPath(dir string) string { return filepath.Join(dir, transitStateFile) }

// HasState reports whether a sealed keyring checkpoint exists. Callers use it
// only during startup to distinguish a first boot from a successful restore;
// it never opens, unseals, or returns the file.
func (s *Store) HasState() (bool, error) {
	if s == nil {
		return false, nil
	}
	_, err := os.Stat(s.path())
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, fmt.Errorf("transit: inspect sealed keyring checkpoint: %w", err)
}

// Save seals the whole service state. It writes atomically: a torn keyring is
// worse than no keyring, because half a version history still looks loadable.
func (s *Store) Save(svc *Service) error {
	if s == nil || svc == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	state := persistedState{Format: transitStateFormat, Rings: map[string]map[string]persistedKey{}}

	svc.mu.Lock()
	tenants := make([]string, 0, len(svc.rings))
	for tenantID := range svc.rings {
		tenants = append(tenants, tenantID)
	}
	sort.Strings(tenants)
	rings := make([]*Keyring, 0, len(tenants))
	for _, tenantID := range tenants {
		rings = append(rings, svc.rings[tenantID])
	}
	svc.mu.Unlock()

	for i, tenantID := range tenants {
		ring := rings[i]
		exported, err := ring.export()
		if err != nil {
			wipePersistedKeys(state)
			return fmt.Errorf("transit: export keyring for tenant %s: %w", tenantID, err)
		}
		if len(exported) > 0 {
			state.Rings[tenantID] = exported
		}
		if retired := persistFacts(ring.retiredFacts()); len(retired) > 0 {
			if state.Retired == nil {
				state.Retired = map[string][]persistedFact{}
			}
			state.Retired[tenantID] = retired
		}
	}
	return s.sealAndCommit(state)
}

// sealAndCommit marshals, seals, and atomically writes an exported state, then
// wipes the private signing material the export copied out of locked memory.
// signer.PKCS8()'s contract says the caller MUST wipe the copy promptly (AN-8);
// before this existed every checkpoint abandoned each signing key's DER on the
// GC heap, recoverable from a heap dump or core file (AUD-201 follow-up B2/V6).
func (s *Store) sealAndCommit(state persistedState) error {
	// export() deep-copies AEAD/HMAC/SignPKCS8 out of the live ring, so every
	// entry here is an independent plaintext copy that must be wiped once the
	// seal below has consumed it (AN-8). This never touches the live keyring.
	defer wipePersistedKeys(state)

	plaintext, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("transit: encode keyring: %w", err)
	}
	defer secret.Wipe(plaintext)
	if len(plaintext) > maxTransitCheckpointBytes {
		return ErrKeyringLimit
	}

	sealed, err := seal.SealDomain(s.wrapper, plaintext, []byte(transitStateFormat), []byte(transitSealDomain))
	if err != nil {
		return fmt.Errorf("transit: seal keyring: %w", err)
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return fmt.Errorf("transit: create keyring dir: %w", err)
	}
	// A unique temp file per write (in the destination directory, so the rename
	// stays same-filesystem atomic). A fixed ".tmp" name let two writers truncate
	// each other mid-rename.
	tmp, err := os.CreateTemp(s.dir, transitStateFile+".tmp-*")
	if err != nil {
		return fmt.Errorf("transit: create temp keyring file: %w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(sealed); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("transit: write sealed keyring: %w", err)
	}
	// fsync the DATA before the rename and the DIRECTORY after it (B4/V5,
	// matching the signer keystore's discipline): without the first, a power
	// loss can make the rename durable before the bytes and commit a torn
	// sealed file that Load fails closed on — blocking startup until an
	// operator deletes the file, at which point the keys are gone anyway.
	if err := syncKeyringFile(tmp); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("transit: sync sealed keyring: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("transit: close sealed keyring: %w", err)
	}
	if err := os.Rename(tmpName, s.path()); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("transit: commit sealed keyring: %w", err)
	}
	// The rename has already made the new keyring the durable file: a clean
	// restart will Load it. The directory fsync only hardens that entry against
	// power loss and is best-effort AFTER the rename. Returning its error would
	// report the checkpoint as failed, and CreateKey/Rotate would then roll the
	// key out of memory while the file already contains it — a restart would
	// resurrect a key the caller was told failed, and the retry would hit
	// "transit: key exists" (AUD-201 follow-up, post-rename divergence guard).
	_ = syncKeyringDir(s.dir)
	return nil
}

// The sync steps are package-level seams because a real power loss cannot be
// unit-tested: the tests swap these to prove the write path issues both syncs
// in order, which is the property the crash-safety argument rests on.
var (
	syncKeyringFile = func(f *os.File) error { return f.Sync() }
	syncKeyringDir  = fsatomic.SyncDirectory
)

// wipePersistedKeys zeroes every exported key copy in state — AEAD, HMAC and
// PKCS#8 signing DER. export() deep-copies all of them out of the live ring, so
// each is an independent plaintext copy that AN-8 requires be wiped once the
// seal has consumed it; leaving any on the GC heap is recoverable from a heap
// dump or core file. It never touches the live keyring, only these copies.
func wipePersistedKeys(state persistedState) {
	for _, keys := range state.Rings {
		wipePersistedRing(keys)
	}
}

func wipePersistedRing(keys map[string]persistedKey) {
	for _, p := range keys {
		wipePersistedKey(p)
	}
}

func wipePersistedKey(p persistedKey) {
	for _, b := range p.AEAD {
		secret.Wipe(b)
	}
	for _, b := range p.HMAC {
		secret.Wipe(b)
	}
	for _, der := range p.SignPKCS8 {
		secret.Wipe(der)
	}
}

// cloneKeyBytes deep-copies a version-indexed key slice, preserving the nil
// version-0 placeholder. The copies are independent of the live ring so a
// concurrent rollback wipe cannot corrupt an in-flight checkpoint's snapshot.
func cloneKeyBytes(src [][]byte) [][]byte {
	if len(src) == 0 {
		return nil
	}
	out := make([][]byte, len(src))
	for i, b := range src {
		if b != nil {
			out[i] = append([]byte(nil), b...)
		}
	}
	return out
}

// Load restores the sealed keyring into svc. A missing file is not an error —
// that is a deployment that has never created a transit key.
func (s *Store) Load(svc *Service) error {
	if s == nil || svc == nil {
		return nil
	}
	f, err := os.Open(s.path()) // #nosec G304 -- the store's own sealed state file (CWE-22)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("transit: read sealed keyring: %w", err)
	}
	defer func() { _ = f.Close() }()
	sealed, err := io.ReadAll(io.LimitReader(f, maxTransitCheckpointBytes+1))
	if err != nil {
		return fmt.Errorf("transit: read sealed keyring: %w", err)
	}
	if len(sealed) > maxTransitCheckpointBytes {
		return ErrKeyringLimit
	}
	plaintext, err := seal.OpenDomain(s.wrapper, sealed, []byte(transitStateFormat), []byte(transitSealDomain))
	if err != nil {
		return fmt.Errorf("transit: unseal keyring: %w", err)
	}
	defer secret.Wipe(plaintext)
	if len(plaintext) > maxTransitCheckpointBytes {
		return ErrKeyringLimit
	}

	var state persistedState
	if err := json.Unmarshal(plaintext, &state); err != nil {
		return fmt.Errorf("transit: decode keyring: %w", err)
	}
	if state.Format != transitStateFormat {
		return fmt.Errorf("transit: sealed keyring has format %q, want %q", state.Format, transitStateFormat)
	}
	for _, keys := range state.Rings {
		if err := validatePersistedRingLimits(keys); err != nil {
			wipePersistedKeys(state)
			return err
		}
	}
	retired := map[string][]Fact{}
	for tenantID, stored := range state.Retired {
		facts, err := restoreRetired(stored)
		if err != nil {
			wipePersistedKeys(state)
			return err
		}
		retired[tenantID] = facts
	}
	for tenantID, keys := range state.Rings {
		ring := svc.ring(tenantID)
		if err := ring.restore(keys); err != nil {
			return fmt.Errorf("transit: restore keyring for tenant %s: %w", tenantID, err)
		}
	}
	for tenantID, facts := range retired {
		ring := svc.ring(tenantID)
		ring.mu.Lock()
		ring.retired = facts
		ring.mu.Unlock()
	}
	return nil
}

// validatePersistedRingLimits bounds what a stored keyring may hold before
// anything is decoded into the ring. A keyring saved before the creation
// limits existed may hold more versions than a key may now gain; it still
// opens, within the history bound and the higher signing-version bound, so
// it can be trimmed back under the limits (C0104).
func validatePersistedRingLimits(keys map[string]persistedKey) error {
	if len(keys) > maxTransitKeysPerTenant {
		return ErrKeyringLimit
	}
	signingVersions := 0
	for name, key := range keys {
		if len(name) == 0 || len(name) > maxTransitKeyNameBytes || key.Latest > maxTransitVersionHistory ||
			key.MinAvailable < 0 || key.MinAvailable > key.Latest {
			return ErrKeyringLimit
		}
		if key.Kind == KindSign {
			floor := key.MinAvailable
			if floor < 1 {
				floor = 1
			}
			signingVersions += key.Latest - floor + 1
		}
	}
	if signingVersions > maxTransitLoadSigningVersions {
		return ErrKeyringLimit
	}
	return nil
}

// export renders the ring's keys for sealing. Signing keys are exported as
// PKCS#8 because a LockedSigner cannot be serialized; the caller seals the
// result immediately and wipes the plaintext.
func (k *Keyring) export() (map[string]persistedKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := make(map[string]persistedKey, len(k.keys))
	for name, nk := range k.keys {
		p := persistedKey{Kind: nk.kind, Latest: nk.latest, MinAvailable: nk.minAvailable}
		if nk.hasFacts() {
			p.Facts = append([]string(nil), nk.facts...)
			for len(p.Facts) < nk.latest+1 {
				p.Facts = append(p.Facts, "")
			}
		}
		// Deep-copy AEAD/HMAC key bytes rather than aliasing the live ring
		// slices. Aliasing let a concurrent failed-checkpoint rollback wipe
		// (discardUnpersistedKey/Version) zero the very bytes another Save was
		// marshaling under Store.mu alone — an unsynchronised read/write race
		// that could seal all-zero, attacker-predictable key material into the
		// keyring (AUD-201 follow-up, T-RACE). The independent copies are wiped
		// after the seal, exactly like the SignPKCS8 DER.
		p.AEAD = cloneKeyBytes(nk.aead)
		p.HMAC = cloneKeyBytes(nk.hmac)
		for _, signer := range nk.sign {
			if signer == nil {
				p.SignPKCS8 = append(p.SignPKCS8, nil)
				continue
			}
			der, err := signer.PKCS8()
			if err != nil {
				// Wipe every plaintext copy already made — this key's AEAD/HMAC
				// and every earlier key's — so a mid-loop failure never abandons
				// key material on the GC heap (AUD-201 follow-up B2/V6).
				wipePersistedKey(p)
				wipePersistedRing(out)
				return nil, fmt.Errorf("export signing key %q: %w", name, err)
			}
			p.SignPKCS8 = append(p.SignPKCS8, der)
		}
		out[name] = p
	}
	return out, nil
}

// restore rebuilds the ring's keys, re-locking signing keys into protected
// memory (AN-8) rather than leaving them on the ordinary heap.
func (k *Keyring) restore(keys map[string]persistedKey) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.keys == nil {
		k.keys = map[string]*namedKey{}
	}
	for name, p := range keys {
		nk, err := restoreKey(name, p)
		if err != nil {
			return err
		}
		k.keys[name] = nk
	}
	return nil
}

// restoreKey rebuilds one named key from its persisted form.
func restoreKey(name string, p persistedKey) (*namedKey, error) {
	nk := &namedKey{kind: p.Kind, latest: p.Latest, minAvailable: p.MinAvailable, facts: append([]string(nil), p.Facts...)}
	// The AEAD/HMAC buffers BECOME the live ring keys (the slice headers are
	// copied, the key bytes are shared), so they must not be wiped here.
	// Only the PKCS#8 DER is a transient copy: LockedKeyFromPKCS8 moves it
	// into locked memory, after which the decoded heap buffer would linger
	// unzeroed for the GC to collect whenever (AUD-201 follow-up B2/V6).
	nk.aead = append(nk.aead, p.AEAD...)
	nk.hmac = append(nk.hmac, p.HMAC...)
	for i, der := range p.SignPKCS8 {
		if len(der) == 0 {
			nk.sign = append(nk.sign, nil)
			continue
		}
		ls, err := crypto.LockedKeyFromPKCS8(der)
		secret.Wipe(der)
		if err != nil {
			for _, s := range nk.sign {
				if s != nil {
					s.Destroy()
				}
			}
			return nil, fmt.Errorf("restore signing key %q version %d: %w", name, i+1, err)
		}
		nk.sign = append(nk.sign, ls)
	}
	return nk, nil
}
