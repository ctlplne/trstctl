// SPDX-License-Identifier: BUSL-1.1

package delegation

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"trstctl.com/trstctl/internal/crypto"
)

const durableScopesFile = "pcas-delegation-scopes-v2.json"

// MaxEpochFloor is the largest value the PostgreSQL bigint projection can
// replay. Refuse a larger command before the isolated signer seals its ratchet.
const MaxEpochFloor = uint64(math.MaxInt64)

// Command is the public, tenant-bound instruction sent to the isolated signer.
// OperationID is the outbox request ID. Exact retries return the original receipt.
type Command struct {
	TenantID      string `json:"tenant_id"`
	OperationID   string `json:"operation_id"`
	Kind          string `json:"kind"`
	ScopeID       string `json:"scope_id"`
	ParentScopeID string `json:"parent_scope_id,omitempty"`
	EpochFloor    uint64 `json:"epoch_floor"`
}

// Receipt is the signer's durable, signed readback of the applied scope state.
type Receipt struct {
	Command
	AppliedParentScopeID string `json:"applied_parent_scope_id"`
	AppliedFloor         uint64 `json:"applied_floor"`
	PublicKeyDER         []byte `json:"public_key_der"`
	Signature            []byte `json:"signature"`
}

func (r Receipt) SignedBody() ([]byte, error) {
	return json.Marshal(struct {
		Domain string `json:"domain"`
		Command
		AppliedParentScopeID string `json:"applied_parent_scope_id"`
		AppliedFloor         uint64 `json:"applied_floor"`
	}{Domain: "trstctl/pcas/delegation/receipt/v1", Command: r.Command,
		AppliedParentScopeID: r.AppliedParentScopeID, AppliedFloor: r.AppliedFloor})
}

func (r Receipt) Verify() error {
	body, err := r.SignedBody()
	if err != nil {
		return err
	}
	return crypto.VerifyMessage(r.PublicKeyDER, body, r.Signature)
}

type persistedScope struct {
	TenantID string `json:"tenant_id"`
	Scope
}

type persistedOperation struct {
	Digest  string  `json:"digest"`
	Receipt Receipt `json:"receipt"`
	// Seq orders a tenant's journal so the oldest entries can be dropped
	// (N0068). Entries written before it existed carry zero and go first.
	Seq uint64 `json:"seq,omitempty"`
}

type durableScopes struct {
	Scopes     []persistedScope              `json:"scopes"`
	Operations map[string]persistedOperation `json:"operations"`
}

const (
	// MaxScopeIDLen bounds scope_id and parent_scope_id in bytes.
	MaxScopeIDLen = 128
	// MaxScopesPerTenant bounds the scopes one tenant can create in the signer.
	MaxScopesPerTenant = 1024
	// MaxJournalPerTenant bounds the applied-operation receipts kept for one
	// tenant (N0068). The journal only answers a retry of a recent command with
	// its original receipt; a retry older than this is evaluated as a new
	// command against the current scope state, which never loosens a floor.
	MaxJournalPerTenant = 256
)

// ValidateScopeID refuses a scope or parent ID that is empty, longer than
// MaxScopeIDLen bytes, or uses a character outside letters, digits and ._:/-.
// It guards new writes only; IDs already persisted still load.
func ValidateScopeID(id string) error {
	if id == "" || len(id) > MaxScopeIDLen {
		return fmt.Errorf("delegation: scope id must be 1 to %d bytes", MaxScopeIDLen)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '.', c == '_', c == ':', c == '/', c == '-':
		default:
			return errors.New("delegation: scope id may contain only letters, digits and ._:/-")
		}
	}
	return nil
}

// DurableScopeStore is signer-owned enforcement state; it has no SQL access.
// The scope and operation receipt are atomically replaced in one fsynced file.
// The file is read and verified once, on first use (or Load). After that an
// in-memory index answers mints, and each write updates memory only after the
// file is renamed and fsynced, so a restart rebuilds exactly what memory held.
type DurableScopeStore struct {
	path string

	loadMu sync.Mutex  // serializes the one-time load
	loaded atomic.Bool // set after ops and the index are populated

	applyMu sync.Mutex // serializes Apply; guards ops and nextSeq
	ops     map[string]persistedOperation
	nextSeq uint64

	idxMu  sync.RWMutex // guards scopes, trees and counts; held briefly, never across I/O
	scopes map[string]persistedScope
	trees  map[string]*Tree
	counts map[string]int
}

func NewDurableScopeStore(dir string) *DurableScopeStore {
	return &DurableScopeStore{path: filepath.Join(dir, durableScopesFile)}
}

// Load reads and verifies the state file once. It is safe to call repeatedly;
// a failed load is not cached.
func (s *DurableScopeStore) Load() error {
	if s.loaded.Load() {
		return nil
	}
	s.loadMu.Lock()
	defer s.loadMu.Unlock()
	if s.loaded.Load() {
		return nil
	}
	state, err := s.readFile()
	if err != nil {
		return err
	}
	scopes := make(map[string]persistedScope, len(state.Scopes))
	trees := map[string]*Tree{}
	counts := map[string]int{}
	for _, sc := range state.Scopes {
		scopes[scopeKey(sc.TenantID, sc.ID)] = sc
		if trees[sc.TenantID] == nil {
			trees[sc.TenantID] = NewTree()
		}
		trees[sc.TenantID].AddScope(sc.ID, sc.Parent, sc.Constraint)
		counts[sc.TenantID]++
	}
	s.ops = state.Operations
	s.nextSeq = 1
	for _, op := range s.ops {
		if op.Seq >= s.nextSeq {
			s.nextSeq = op.Seq + 1
		}
	}
	s.idxMu.Lock()
	s.scopes, s.trees, s.counts = scopes, trees, counts
	s.idxMu.Unlock()
	s.loaded.Store(true)
	return nil
}

func scopeKey(tenantID, id string) string { return tenantID + "\x00" + id }

// Apply invokes sign only after validating the resulting tenant tree. The sign
// callback must journal a signature by operation ID, so a crash between signing
// and the scope-file rename replays byte-identical evidence.
func (s *DurableScopeStore) Apply(cmd Command, sign func(string, []byte) ([]byte, []byte, error)) (Receipt, error) {
	if cmd.EpochFloor > MaxEpochFloor {
		return Receipt{}, errors.New("delegation: epoch floor exceeds the projectable maximum")
	}
	if cmd.TenantID == "" || cmd.OperationID == "" || cmd.ScopeID == "" ||
		(cmd.Kind != "scope" && cmd.Kind != "floor") || cmd.ScopeID == cmd.ParentScopeID {
		return Receipt{}, errors.New("delegation: invalid tenant, operation, kind or scope")
	}
	if cmd.Kind == "floor" && cmd.ParentScopeID != "" {
		return Receipt{}, errors.New("delegation: floor command cannot change parent")
	}
	body, err := json.Marshal(cmd)
	if err != nil {
		return Receipt{}, err
	}
	digest := crypto.SHA256Sum(body)
	digestHex := hex.EncodeToString(digest[:])
	if err := s.Load(); err != nil {
		return Receipt{}, err
	}
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	opKey := scopeKey(cmd.TenantID, cmd.OperationID)
	if old, exists := s.ops[opKey]; exists {
		if old.Digest != digestHex {
			return Receipt{}, errors.New("delegation: operation id reused with different command")
		}
		if err := old.Receipt.Verify(); err != nil {
			return Receipt{}, fmt.Errorf("delegation: corrupt stored receipt: %w", err)
		}
		return old.Receipt, nil
	}
	key := scopeKey(cmd.TenantID, cmd.ScopeID)
	s.idxMu.RLock()
	current, exists := s.scopes[key]
	tree := s.trees[cmd.TenantID]
	count := s.counts[cmd.TenantID]
	var pathErr error
	if exists {
		_, pathErr = tree.Path(cmd.ScopeID)
	} else if cmd.Kind == "scope" && cmd.ParentScopeID != "" && tree != nil {
		_, pathErr = tree.Path(cmd.ParentScopeID)
	} else if cmd.Kind == "scope" && cmd.ParentScopeID != "" {
		pathErr = fmt.Errorf("delegation: unknown scope %q", cmd.ParentScopeID)
	}
	s.idxMu.RUnlock()
	if cmd.Kind == "floor" && !exists {
		return Receipt{}, fmt.Errorf("delegation: unknown scope %q", cmd.ScopeID)
	}
	next := current
	if exists {
		if cmd.Kind == "scope" && current.Parent != cmd.ParentScopeID {
			return Receipt{}, errors.New("delegation: scope parent is immutable")
		}
		if cmd.EpochFloor < current.Constraint.EpochFloor {
			return Receipt{}, errors.New("delegation: epoch floor cannot decrease")
		}
		if cmd.Kind == "floor" && cmd.EpochFloor == current.Constraint.EpochFloor {
			return Receipt{}, errors.New("delegation: epoch floor already at this value")
		}
		next.Constraint.EpochFloor = cmd.EpochFloor
	} else {
		if err := ValidateScopeID(cmd.ScopeID); err != nil {
			return Receipt{}, err
		}
		if cmd.ParentScopeID != "" {
			if err := ValidateScopeID(cmd.ParentScopeID); err != nil {
				return Receipt{}, err
			}
		}
		if count >= MaxScopesPerTenant {
			return Receipt{}, fmt.Errorf("delegation: tenant already has the maximum of %d scopes", MaxScopesPerTenant)
		}
		next = persistedScope{TenantID: cmd.TenantID,
			Scope: Scope{ID: cmd.ScopeID, Parent: cmd.ParentScopeID, Constraint: Constraint{EpochFloor: cmd.EpochFloor}}}
	}
	if pathErr != nil {
		return Receipt{}, pathErr // missing ancestor or cycle
	}
	receipt := Receipt{Command: cmd, AppliedParentScopeID: next.Parent, AppliedFloor: next.Constraint.EpochFloor}
	signedBody, err := receipt.SignedBody()
	if err != nil {
		return Receipt{}, err
	}
	if sign == nil {
		return Receipt{}, errors.New("delegation: signer receipt callback unavailable")
	}
	receipt.PublicKeyDER, receipt.Signature, err = sign(cmd.OperationID, signedBody)
	if err != nil {
		return Receipt{}, err
	}
	if err := receipt.Verify(); err != nil {
		return Receipt{}, fmt.Errorf("delegation: invalid signer receipt: %w", err)
	}
	// Persist first, then publish to memory. ops is applyMu-owned, so the
	// temporary insert is invisible to readers and is undone if the save fails.
	s.ops[opKey] = persistedOperation{Digest: digestHex, Receipt: receipt, Seq: s.nextSeq}
	dropped := s.compactJournalLocked(cmd.TenantID)
	s.idxMu.RLock()
	snapshot := make([]persistedScope, 0, len(s.scopes)+1)
	for k, sc := range s.scopes {
		if k != key {
			snapshot = append(snapshot, sc)
		}
	}
	s.idxMu.RUnlock()
	snapshot = append(snapshot, next)
	if err := s.saveLocked(durableScopes{Scopes: snapshot, Operations: s.ops}); err != nil {
		delete(s.ops, opKey)
		for k, op := range dropped {
			s.ops[k] = op
		}
		return Receipt{}, err
	}
	s.nextSeq++
	s.idxMu.Lock()
	s.scopes[key] = next
	if s.trees[cmd.TenantID] == nil {
		s.trees[cmd.TenantID] = NewTree()
	}
	s.trees[cmd.TenantID].AddScope(next.ID, next.Parent, next.Constraint)
	if !exists {
		s.counts[cmd.TenantID]++
	}
	s.idxMu.Unlock()
	return receipt, nil
}

// compactJournalLocked drops the tenant's oldest journal entries beyond
// MaxJournalPerTenant and returns what it dropped, so a failed save can put
// them back. One tenant's volume never touches another tenant's entries.
func (s *DurableScopeStore) compactJournalLocked(tenantID string) map[string]persistedOperation {
	prefix := tenantID + "\x00"
	var keys []string
	for k := range s.ops {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	if len(keys) <= MaxJournalPerTenant {
		return nil
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := s.ops[keys[i]], s.ops[keys[j]]
		if a.Seq != b.Seq {
			return a.Seq < b.Seq
		}
		return keys[i] < keys[j]
	})
	dropped := map[string]persistedOperation{}
	for _, k := range keys[:len(keys)-MaxJournalPerTenant] {
		dropped[k] = s.ops[k]
		delete(s.ops, k)
	}
	return dropped
}

// CheckAndBind answers from the in-memory tenant tree. After the one-time load
// it does no file I/O and does not wait on an in-flight Apply's fsync.
func (s *DurableScopeStore) CheckAndBind(tenantID, scope string, targetEpoch uint64) (string, error) {
	if err := s.Load(); err != nil {
		return "", err
	}
	s.idxMu.RLock()
	defer s.idxMu.RUnlock()
	tree := s.trees[tenantID]
	if tree == nil {
		tree = NewTree()
	}
	return NewMinterConstraint(tree).CheckAndBind(tenantID, scope, targetEpoch)
}

func (s *DurableScopeStore) readFile() (durableScopes, error) {
	state := durableScopes{Operations: map[string]persistedOperation{}}
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return state, fmt.Errorf("delegation: read durable scopes: %w", err)
	}
	if state.Operations == nil {
		return state, errors.New("delegation: missing operation journal")
	}
	seen := map[string]bool{}
	for _, scope := range state.Scopes {
		key := scopeKey(scope.TenantID, scope.ID)
		if scope.TenantID == "" || scope.ID == "" || seen[key] {
			return state, errors.New("delegation: invalid or duplicate persisted scope")
		}
		seen[key] = true
	}
	for _, op := range state.Operations {
		if err := op.Receipt.Verify(); err != nil {
			return state, fmt.Errorf("delegation: invalid persisted receipt: %w", err)
		}
	}
	return state, nil
}

func (s *DurableScopeStore) saveLocked(state durableScopes) error {
	sort.Slice(state.Scopes, func(i, j int) bool {
		return scopeKey(state.Scopes[i].TenantID, state.Scopes[i].ID) < scopeKey(state.Scopes[j].TenantID, state.Scopes[j].ID)
	})
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".pcas-delegation-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if err := f.Chmod(0o600); err != nil {
		return errors.Join(err, f.Close())
	}
	if _, err := f.Write(data); err != nil {
		return errors.Join(err, f.Close())
	}
	if err := f.Sync(); err != nil {
		return errors.Join(err, f.Close())
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), s.path); err != nil {
		return err
	}
	d, err := os.Open(dir) // #nosec G304 -- signer-owned keystore directory selected at signer startup; fsync makes the scope rename durable (CWE-22)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
