// SPDX-License-Identifier: BUSL-1.1

package transit

import (
	"context"
	"errors"
	"fmt"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// Retiring key material (C0104). Without these a tenant's keyring could only
// grow: its versions and keys counted against the limits forever, and the only
// way back under them was a manual database change. TrimKey destroys a key's
// versions below a chosen one; DeleteKey destroys the whole key. Both are
// irreversible crypto-shredding: ciphertext under a destroyed version can never
// be decrypted again, so the API serves them only to the keys:approve
// authority. Like a rotation, each is saved first and then recorded as a fact
// in the event log; the fact is saved with the keyring so a failed append is
// appended by the next reconcile.

// ErrTrimRange means a trim named no version above the oldest retained one
// or one beyond the key's current version.
var ErrTrimRange = errors.New("transit: min_available_version must be above the oldest retained version and at most the current version")

// retirement is one staged trim or delete: the material it took out of the
// ring, kept until the save's verdict either wipes it or puts it back.
type retirement struct {
	k       *Keyring
	name    string
	key     *namedKey // set by a delete: the whole key
	aead    map[int][]byte
	hmac    map[int][]byte
	sign    map[int]*crypto.LockedSigner
	facts   map[int]string
	prevMin int
	fact    Fact
}

// commit wipes the retired material once the save succeeded (AN-8).
func (r *retirement) commit() {
	if r.key != nil {
		destroyNamedKey(r.key)
		return
	}
	for _, b := range r.aead {
		secret.Wipe(b)
	}
	for _, b := range r.hmac {
		secret.Wipe(b)
	}
	for _, s := range r.sign {
		s.Destroy()
	}
}

// undo puts the material back after a failed or lost save.
func (r *retirement) undo() {
	k := r.k
	k.mu.Lock()
	defer k.mu.Unlock()
	for i := len(k.retired) - 1; i >= 0; i-- {
		if k.retired[i].ID == r.fact.ID {
			k.retired = append(k.retired[:i], k.retired[i+1:]...)
			break
		}
	}
	if r.key != nil {
		if _, taken := k.keys[r.name]; !taken {
			k.keys[r.name] = r.key
		} else {
			destroyNamedKey(r.key)
		}
		return
	}
	nk, ok := k.keys[r.name]
	if !ok {
		r.commit()
		return
	}
	for v, b := range r.aead {
		nk.aead[v] = b
	}
	for v, b := range r.hmac {
		nk.hmac[v] = b
	}
	for v, s := range r.sign {
		nk.sign[v] = s
	}
	for v, id := range r.facts {
		if v < len(nk.facts) {
			nk.facts[v] = id
		}
	}
	nk.minAvailable = r.prevMin
}

func destroyNamedKey(nk *namedKey) {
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

// retireFactRoom refuses a new trim or delete while the ring already holds
// the most unrecorded retirement facts it may; the reconcile records and
// prunes them. The caller holds k.mu.
func (k *Keyring) retireFactRoom() error {
	if len(k.retired) >= maxTransitRetiredFacts {
		return fmt.Errorf("%w: trim and delete facts await recording; retry after the next reconcile", ErrKeyringLimit)
	}
	return nil
}

// trimStaged takes the versions below minAvailable out of the named key.
func (k *Keyring) trimStaged(name string, minAvailable int) (*retirement, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	nk, ok := k.keys[name]
	if !ok {
		return nil, missf("transit: unknown key %q", name)
	}
	if minAvailable <= nk.floor() || minAvailable > nk.current() {
		return nil, ErrTrimRange
	}
	if err := k.retireFactRoom(); err != nil {
		return nil, err
	}
	factID, err := newFactID()
	if err != nil {
		return nil, err
	}
	r := &retirement{k: k, name: name, prevMin: nk.minAvailable, facts: map[int]string{},
		fact: Fact{ID: factID, Key: name, Kind: nk.kind, Version: minAvailable, Action: FactTrimmed}}
	switch nk.kind {
	case KindAEAD:
		r.aead = map[int][]byte{}
	case KindHMAC:
		r.hmac = map[int][]byte{}
	case KindSign:
		r.sign = map[int]*crypto.LockedSigner{}
	}
	for v := nk.floor(); v < minAvailable; v++ {
		switch nk.kind {
		case KindAEAD:
			if v < len(nk.aead) && nk.aead[v] != nil {
				r.aead[v], nk.aead[v] = nk.aead[v], nil
			}
		case KindHMAC:
			if v < len(nk.hmac) && nk.hmac[v] != nil {
				r.hmac[v], nk.hmac[v] = nk.hmac[v], nil
			}
		case KindSign:
			if v < len(nk.sign) && nk.sign[v] != nil {
				r.sign[v], nk.sign[v] = nk.sign[v], nil
			}
		}
		if v < len(nk.facts) {
			r.facts[v], nk.facts[v] = nk.facts[v], ""
		}
	}
	nk.minAvailable = minAvailable
	k.retired = append(k.retired, r.fact)
	return r, nil
}

// deleteStaged takes the whole named key out of the ring.
func (k *Keyring) deleteStaged(name string) (*retirement, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	nk, ok := k.keys[name]
	if !ok {
		return nil, missf("transit: unknown key %q", name)
	}
	if nk.pending != 0 {
		return nil, errors.New("transit: the key has an unsaved version; retry")
	}
	if err := k.retireFactRoom(); err != nil {
		return nil, err
	}
	factID, err := newFactID()
	if err != nil {
		return nil, err
	}
	r := &retirement{k: k, name: name, key: nk,
		fact: Fact{ID: factID, Key: name, Kind: nk.kind, Version: nk.latest, Action: FactDeleted}}
	delete(k.keys, name)
	k.retired = append(k.retired, r.fact)
	return r, nil
}

// pruneRetired drops the retirement facts the event log records. It returns a
// nil undo when nothing changed.
func (k *Keyring) pruneRetired(recorded map[string]bool) func() {
	k.mu.Lock()
	defer k.mu.Unlock()
	before := append([]Fact(nil), k.retired...)
	kept := k.retired[:0:0]
	for _, f := range k.retired {
		if !recorded[f.ID] {
			kept = append(kept, f)
		}
	}
	if len(kept) == len(k.retired) {
		return nil
	}
	k.retired = kept
	return func() {
		k.mu.Lock()
		defer k.mu.Unlock()
		k.retired = before
	}
}

func (k *Keyring) retiredFacts() []Fact {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]Fact(nil), k.retired...)
}

// TrimKey destroys the named key's versions below minAvailable. Ciphertext,
// MACs and signatures under them can no longer be decrypted or verified by
// this key. The key's own lifecycle facts are recorded first, so the log
// holds every version the trim destroys.
func (s *Service) TrimKey(ctx context.Context, tenantID, name string, minAvailable int) (KeyInfo, error) {
	var info KeyInfo
	err := s.retire(ctx, tenantID, name, func(k *Keyring) (*retirement, error) {
		r, err := k.trimStaged(name, minAvailable)
		if err != nil {
			return nil, err
		}
		kind, _ := k.Kind(name)
		k.mu.Lock()
		nk := k.keys[name]
		info = KeyInfo{Name: name, Kind: kind, Version: nk.latest, MinAvailable: nk.floor()}
		k.mu.Unlock()
		return r, nil
	})
	return info, err
}

// DeleteKey destroys the named key and every version of it.
func (s *Service) DeleteKey(ctx context.Context, tenantID, name string) error {
	return s.retire(ctx, tenantID, name, func(k *Keyring) (*retirement, error) {
		return k.deleteStaged(name)
	})
}

func (s *Service) retire(ctx context.Context, tenantID, name string, stage func(*Keyring) (*retirement, error)) error {
	rec := s.factRecorder()
	if p := s.sharedState(); p != nil {
		return s.withSharedAdmission(ctx, p, tenantID, func(held context.Context) error {
			k, err := s.loadShared(held, p, tenantID, true)
			if err != nil {
				return err
			}
			if rec != nil {
				if err := s.recordFacts(held, rec, tenantID, k.keyFacts(name)); err != nil {
					return err
				}
				if err := s.pruneRecordedRetired(held, p, rec, tenantID); err != nil {
					return err
				}
			}
			var staged *retirement
			if err := s.mutateSharedAdmitted(held, p, tenantID, func(k *Keyring) (func(), error) {
				r, err := stage(k)
				if err != nil {
					return nil, err
				}
				staged = r
				return r.undo, nil
			}); err != nil {
				return err
			}
			staged.commit()
			s.afterRetire(held, rec, tenantID, staged)
			return nil
		})
	}
	k := s.ring(tenantID)
	if rec != nil {
		if err := s.recordFacts(ctx, rec, tenantID, k.keyFacts(name)); err != nil {
			return err
		}
	}
	r, err := stage(k)
	if err != nil {
		return err
	}
	if err := s.checkpoint(); err != nil {
		r.undo()
		return fmt.Errorf("transit: persist keyring after %s: %w", r.fact.Action, err)
	}
	r.commit()
	s.afterRetire(ctx, rec, tenantID, r)
	return nil
}

// afterRetire records a saved trim or delete. A failed append leaves the fact
// saved with the keyring for the next reconcile. Without a recorder the
// retirement is an audit record.
func (s *Service) afterRetire(ctx context.Context, rec FactRecorder, tenantID string, r *retirement) {
	if rec == nil {
		_ = r.k.event(ctx, r.fact.EventType(), r.name)
		return
	}
	_ = s.recordFacts(ctx, rec, tenantID, []Fact{r.fact})
}

// pruneRecordedRetired saves the keyring without the retirement facts the
// event log already records, so they stop counting against the bound.
func (s *Service) pruneRecordedRetired(ctx context.Context, p *sharedPersistence, rec FactRecorder, tenantID string) error {
	k, err := s.loadShared(ctx, p, tenantID, false)
	if err != nil {
		return err
	}
	pending := k.retiredFacts()
	if len(pending) == 0 {
		return nil
	}
	ids := make([]string, 0, len(pending))
	for _, f := range pending {
		ids = append(ids, f.ID)
	}
	at, err := rec.Recorded(ctx, tenantID, ids)
	if err != nil {
		return fmt.Errorf("transit: read recorded facts: %w", err)
	}
	if len(at) == 0 {
		return nil
	}
	recorded := make(map[string]bool, len(at))
	for id := range at {
		recorded[id] = true
	}
	return s.mutateSharedAdmitted(ctx, p, tenantID, func(k *Keyring) (func(), error) {
		return k.pruneRetired(recorded), nil
	})
}
