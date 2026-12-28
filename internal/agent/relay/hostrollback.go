// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"trstctl.com/trstctl/internal/connector"
	trstcrypto "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/secretfile"
)

const (
	hostRollbackStateVersion = 1
	hostRollbackKeyFile      = "sealing.key"
)

var (
	// ErrHostRollbackPredecessorMissing is terminal: this host has no bounded
	// predecessor matching the requested fingerprint. Retrying cannot create
	// historical key material that was never retained here.
	ErrHostRollbackPredecessorMissing = errors.New("relay: requested host rollback predecessor is not retained on this agent")
	// ErrHostRollbackStateMismatch means the durable file belongs to a
	// different connector/target or carries an unsupported format. It is
	// refused before any host file is changed.
	ErrHostRollbackStateMismatch = errors.New("relay: host rollback state does not match the requested target")
)

// HostRollbackStore is the host agent's two-generation predecessor ledger.
//
// The control plane cannot restore a host certificate because it deliberately
// does not retain the subject key. The enrolled host agent can: immediately
// after a successful deploy it keeps the active bundle and the one bundle it
// replaced. The whole ledger is AES-GCM encrypted under a 0600 machine-local
// key. No key is kept resident between operations.
//
// Each target has its own mutex. The outbox effect lane provides the matching
// exclusion across agents/processes; this mutex closes the in-process window
// between opening the predecessor, writing files, reloading, verifying, and
// atomically rotating the ledger.
type HostRollbackStore struct {
	root     string
	tenantID string
	locks    sync.Map // map[tenant\x00connector\x00targetID]*sync.Mutex
	files    *ManagedFiles
	folders  *connector.FolderMemory
}

// destination is the host profile for one destination's work: with what the
// host remembers about its folders, and whether it delivered there before.
func (s *HostRollbackStore) destination(profile connector.LocalOpsConfig, connectorName, targetID string) connector.LocalOpsConfig {
	if s == nil {
		return profile
	}
	profile.Folders, profile.Notes = s.folders, &connector.LinkNotes{}
	connectorName, targetID, _, err := normalizeHostRollbackIdentity(connectorName, targetID, "unused")
	if err != nil {
		return profile
	}
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	// A ledger holds a state only once something was installed.
	if state, err := s.load(connectorName, targetID); err == nil {
		wipeHostRollbackState(state)
		profile.Delivered = true
	}
	return profile
}

// Files is the watch over the files this agent installed.
func (s *HostRollbackStore) Files() *ManagedFiles { return s.files }

type hostRollbackSnapshot struct {
	Fingerprint string `json:"fingerprint"`
	CertPEM     []byte `json:"cert_pem"`
	KeyPEM      []byte `json:"key_pem"`
	// Present only for the first installation that retained an on-disk predecessor.
	AdoptionJob string `json:"adoption_job,omitempty"`
}

type hostRollbackState struct {
	Version          int                   `json:"version"`
	TenantID         string                `json:"tenant_id"`
	Connector        string                `json:"connector"`
	TargetID         string                `json:"target_id"`
	Active           *hostRollbackSnapshot `json:"active,omitempty"`
	Previous         *hostRollbackSnapshot `json:"previous,omitempty"`
	PQCRunID         string                `json:"pqc_run_id,omitempty"`
	PQCPinned        *hostRollbackSnapshot `json:"pqc_pinned,omitempty"`
	PQCPending       *hostPQCPending       `json:"pqc_pending,omitempty"`
	ReprotectJobID   string                `json:"reprotect_job_id,omitempty"`
	ReprotectPinned  *hostRollbackSnapshot `json:"reprotect_pinned,omitempty"`
	ReprotectPending *hostReprotectPending `json:"reprotect_pending,omitempty"`
}

// One CSR and one signed certificate survive a claim retry. The subject key is
// already retained in ReprotectPinned; duplicating it here would widen custody.
type hostReprotectPending struct {
	JobID       string `json:"job_id"`
	CSRDER      []byte `json:"csr_der"`
	CertPEM     []byte `json:"cert_pem,omitempty"`
	ChainPEM    []byte `json:"chain_pem,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

func cloneReprotectPending(in *hostReprotectPending) *hostReprotectPending {
	if in == nil {
		return nil
	}
	return &hostReprotectPending{JobID: in.JobID, CSRDER: append([]byte(nil), in.CSRDER...),
		CertPEM: append([]byte(nil), in.CertPEM...), ChainPEM: append([]byte(nil), in.ChainPEM...), Fingerprint: in.Fingerprint}
}

func wipeReprotectPending(in *hostReprotectPending) {
	if in == nil {
		return
	}
	secret.Wipe(in.CSRDER)
	secret.Wipe(in.CertPEM)
	secret.Wipe(in.ChainPEM)
}

func (s *HostRollbackStore) LoadReprotectPending(connectorName, targetID, jobID string) (*hostReprotectPending, error) {
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	state, err := s.load(connectorName, targetID)
	if err != nil {
		return nil, err
	}
	defer wipeHostRollbackState(state)
	if state.ReprotectJobID != jobID || state.ReprotectPinned == nil {
		return nil, ErrHostRollbackStateMismatch
	}
	return cloneReprotectPending(state.ReprotectPending), nil
}

func (s *HostRollbackStore) RecordReprotectCSR(connectorName, targetID, jobID string, csrDER []byte) error {
	if jobID == "" || len(csrDER) == 0 {
		return ErrHostRollbackStateMismatch
	}
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	state, err := s.load(connectorName, targetID)
	if err != nil {
		return err
	}
	defer wipeHostRollbackState(state)
	if state.ReprotectJobID != jobID || state.ReprotectPinned == nil {
		return ErrHostRollbackStateMismatch
	}
	if state.ReprotectPending != nil {
		if state.ReprotectPending.JobID != jobID || !bytes.Equal(state.ReprotectPending.CSRDER, csrDER) {
			return ErrHostRollbackStateMismatch
		}
		return nil
	}
	state.ReprotectPending = &hostReprotectPending{JobID: jobID, CSRDER: append([]byte(nil), csrDER...)}
	return s.save(state)
}

func (s *HostRollbackStore) RecordReprotectCertificate(connectorName, targetID, jobID string, certPEM, chainPEM []byte, fingerprint string) error {
	if len(certPEM) == 0 || fingerprint == "" {
		return ErrHostRollbackStateMismatch
	}
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	state, err := s.load(connectorName, targetID)
	if err != nil {
		return err
	}
	defer wipeHostRollbackState(state)
	pending := state.ReprotectPending
	if state.ReprotectJobID != jobID || pending == nil || pending.JobID != jobID {
		return ErrHostRollbackStateMismatch
	}
	if len(pending.CertPEM) != 0 {
		if !bytes.Equal(pending.CertPEM, certPEM) || !bytes.Equal(pending.ChainPEM, chainPEM) || pending.Fingerprint != fingerprint {
			return ErrHostRollbackStateMismatch
		}
		return nil
	}
	pending.CertPEM = append([]byte(nil), certPEM...)
	pending.ChainPEM = append([]byte(nil), chainPEM...)
	pending.Fingerprint = fingerprint
	return s.save(state)
}

func (s *HostRollbackStore) ClearReprotectPending(connectorName, targetID, jobID, fingerprint string) error {
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	state, err := s.load(connectorName, targetID)
	if err != nil {
		return err
	}
	defer wipeHostRollbackState(state)
	if state.ReprotectJobID != jobID || state.ReprotectPinned == nil || state.ReprotectPending == nil ||
		state.ReprotectPending.Fingerprint != fingerprint || state.Active == nil || state.Active.Fingerprint != fingerprint {
		return ErrHostRollbackStateMismatch
	}
	wipeReprotectPending(state.ReprotectPending)
	state.ReprotectPending = nil
	return s.save(state)
}

// A pending host CSR stays encrypted on this machine until the signed terminal
// report is accepted. A reclaimed job reuses the same key and certificate.
type hostPQCPending struct {
	RunID       string `json:"run_id"`
	AssetID     string `json:"asset_id"`
	CSRDER      []byte `json:"csr_der"`
	KeyPEM      []byte `json:"key_pem"`
	CertPEM     []byte `json:"cert_pem,omitempty"`
	ChainPEM    []byte `json:"chain_pem,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

func clonePQCPending(in *hostPQCPending) *hostPQCPending {
	if in == nil {
		return nil
	}
	return &hostPQCPending{RunID: in.RunID, AssetID: in.AssetID,
		CSRDER: append([]byte(nil), in.CSRDER...), KeyPEM: append([]byte(nil), in.KeyPEM...),
		CertPEM: append([]byte(nil), in.CertPEM...), ChainPEM: append([]byte(nil), in.ChainPEM...), Fingerprint: in.Fingerprint}
}

func wipePQCPending(in *hostPQCPending) {
	if in == nil {
		return
	}
	secret.Wipe(in.CSRDER)
	secret.Wipe(in.KeyPEM)
	secret.Wipe(in.CertPEM)
	secret.Wipe(in.ChainPEM)
}

// LoadPQCPending returns an owned copy which the caller must wipe. It refuses
// another run or asset while a signed outcome is unresolved.
func (s *HostRollbackStore) LoadPQCPending(connectorName, targetID, runID, assetID string) (*hostPQCPending, error) {
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	state, err := s.load(connectorName, targetID)
	if err != nil {
		return nil, err
	}
	defer wipeHostRollbackState(state)
	if state.PQCRunID != runID || state.PQCPinned == nil {
		return nil, ErrHostRollbackStateMismatch
	}
	if state.PQCPending != nil && (state.PQCPending.RunID != runID || state.PQCPending.AssetID != assetID) {
		return nil, ErrHostRollbackStateMismatch
	}
	return clonePQCPending(state.PQCPending), nil
}

func (s *HostRollbackStore) RecordPQCKey(connectorName, targetID, runID, assetID string, csrDER, keyPEM []byte) error {
	if runID == "" || assetID == "" || len(csrDER) == 0 || len(keyPEM) == 0 {
		return errors.New("relay: pending PQC key is incomplete")
	}
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	state, err := s.load(connectorName, targetID)
	if err != nil {
		return err
	}
	defer wipeHostRollbackState(state)
	if state.PQCRunID != runID || state.PQCPinned == nil {
		return ErrHostRollbackStateMismatch
	}
	if pending := state.PQCPending; pending != nil {
		if pending.RunID != runID || pending.AssetID != assetID || !bytes.Equal(pending.CSRDER, csrDER) || !bytes.Equal(pending.KeyPEM, keyPEM) {
			return ErrHostRollbackStateMismatch
		}
		return nil
	}
	state.PQCPending = &hostPQCPending{RunID: runID, AssetID: assetID, CSRDER: append([]byte(nil), csrDER...), KeyPEM: append([]byte(nil), keyPEM...)}
	return s.save(state)
}

func (s *HostRollbackStore) RecordPQCCertificate(connectorName, targetID, runID, assetID string, certPEM, chainPEM []byte, fingerprint string) error {
	if len(certPEM) == 0 || fingerprint == "" {
		return errors.New("relay: pending PQC certificate is incomplete")
	}
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	state, err := s.load(connectorName, targetID)
	if err != nil {
		return err
	}
	defer wipeHostRollbackState(state)
	p := state.PQCPending
	if state.PQCRunID != runID || p == nil || p.RunID != runID || p.AssetID != assetID {
		return ErrHostRollbackStateMismatch
	}
	if len(p.CertPEM) != 0 {
		if !bytes.Equal(p.CertPEM, certPEM) || !bytes.Equal(p.ChainPEM, chainPEM) || p.Fingerprint != fingerprint {
			return ErrHostRollbackStateMismatch
		}
		return nil
	}
	p.CertPEM = append([]byte(nil), certPEM...)
	p.ChainPEM = append([]byte(nil), chainPEM...)
	p.Fingerprint = fingerprint
	return s.save(state)
}

func (s *HostRollbackStore) ClearPQCPending(connectorName, targetID, runID, assetID string) error {
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	state, err := s.load(connectorName, targetID)
	if err != nil {
		return err
	}
	defer wipeHostRollbackState(state)
	if state.PQCRunID != runID || state.PQCPending == nil || state.PQCPending.AssetID != assetID {
		return ErrHostRollbackStateMismatch
	}
	wipePQCPending(state.PQCPending)
	state.PQCPending = nil
	return s.save(state)
}

func (s *HostRollbackStore) HasPQCPredecessor(connectorName, targetID, runID, fingerprint string) (bool, error) {
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	state, err := s.load(connectorName, targetID)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer wipeHostRollbackState(state)
	if state.PQCRunID == "" {
		return false, nil
	}
	return state.PQCRunID == runID && state.PQCPinned != nil && sameHostRollbackFingerprint(state.PQCPinned.Fingerprint, fingerprint), nil
}

// PinPQCPredecessor seals a certificate and key already installed on an
// operator-owned host before a first managed replacement. A later deploy must
// never manufacture its rollback predecessor from the newly issued material.

// The run-pinned snapshot survives ordinary two-generation renewal rotation
// until an exact, independently verified rollback clears it. A different run
// cannot overwrite an unresolved predecessor.
func (s *HostRollbackStore) PinPQCPredecessor(connectorName, targetID, runID, fingerprint string, certPEM, keyPEM []byte) error {
	connectorName, targetID, fingerprint, err := normalizeHostRollbackIdentity(connectorName, targetID, fingerprint)
	if err != nil {
		return err
	}
	if strings.TrimSpace(runID) == "" {
		return errors.New("relay: PQC predecessor pin requires a run id")
	}
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		return errors.New("relay: predecessor adoption requires certificate and private-key bytes")
	}
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	state, err := s.load(connectorName, targetID)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if state != nil {
		defer wipeHostRollbackState(state)
		if state.ReprotectJobID != "" {
			return ErrHostRollbackStateMismatch
		}
		if state.PQCRunID != "" {
			if state.PQCRunID != runID || state.PQCPinned == nil ||
				state.PQCPinned.Fingerprint != fingerprint || !bytes.Equal(state.PQCPinned.CertPEM, certPEM) || !bytes.Equal(state.PQCPinned.KeyPEM, keyPEM) {
				return ErrHostRollbackStateMismatch
			}
			return nil
		}
		if state.Active == nil || state.Active.Fingerprint != fingerprint || !bytes.Equal(state.Active.CertPEM, certPEM) || !bytes.Equal(state.Active.KeyPEM, keyPEM) {
			return ErrHostRollbackStateMismatch
		}
		state.PQCRunID = runID
		state.PQCPinned = cloneHostRollbackSnapshot(state.Active)
		return s.save(state)
	}
	state = &hostRollbackState{
		Version: hostRollbackStateVersion, TenantID: s.tenantID,
		Connector: connectorName, TargetID: targetID, PQCRunID: runID,
		Active: &hostRollbackSnapshot{
			Fingerprint: fingerprint,
			CertPEM:     append([]byte(nil), certPEM...),
			KeyPEM:      append([]byte(nil), keyPEM...),
		},
	}
	state.PQCPinned = cloneHostRollbackSnapshot(state.Active)
	defer wipeHostRollbackState(state)
	return s.save(state)
}

// RestorePQC borrows the pinned pre-migration bundle and makes it active only
// after independent listener verification. The pin stays until the signed
// result is accepted by the control plane, so a report crash is retryable.
func (s *HostRollbackStore) RestorePQC(connectorName, targetID, runID, fingerprint string, fn func(certPEM, keyPEM []byte) (bool, error)) error {
	if fn == nil || strings.TrimSpace(runID) == "" {
		return errors.New("relay: PQC restore requires run id and callback")
	}
	connectorName, targetID, fingerprint, err := normalizeHostRollbackIdentity(connectorName, targetID, fingerprint)
	if err != nil {
		return err
	}
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	state, err := s.load(connectorName, targetID)
	if errors.Is(err, fs.ErrNotExist) {
		return ErrHostRollbackPredecessorMissing
	}
	if err != nil {
		return err
	}
	defer wipeHostRollbackState(state)
	if state.PQCRunID != runID || state.PQCPinned == nil || state.PQCPinned.Fingerprint != fingerprint {
		return ErrHostRollbackPredecessorMissing
	}
	commit, err := fn(state.PQCPinned.CertPEM, state.PQCPinned.KeyPEM)
	if err != nil || !commit {
		return err
	}
	if state.Active.Fingerprint != fingerprint {
		wipeHostRollbackSnapshot(state.Previous)
		state.Previous = state.Active
		state.Active = cloneHostRollbackSnapshot(state.PQCPinned)
	}
	return s.save(state)
}

func (s *HostRollbackStore) FinalizePQCRestore(connectorName, targetID, runID, fingerprint string) error {
	connectorName, targetID, fingerprint, err := normalizeHostRollbackIdentity(connectorName, targetID, fingerprint)
	if err != nil {
		return err
	}
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	state, err := s.load(connectorName, targetID)
	if err != nil {
		return err
	}
	defer wipeHostRollbackState(state)
	if state.PQCRunID != runID || state.PQCPinned == nil || state.Active == nil ||
		state.PQCPinned.Fingerprint != fingerprint || state.Active.Fingerprint != fingerprint {
		return ErrHostRollbackStateMismatch
	}
	wipeHostRollbackSnapshot(state.PQCPinned)
	state.PQCPinned = nil
	state.PQCRunID = ""
	wipePQCPending(state.PQCPending)
	state.PQCPending = nil
	return s.save(state)
}

// PinReprotectPredecessor seals the independently verified, installed host
// bundle before a CA re-protection job issues a replacement. It is bound to one
// job and cannot be displaced by a renewal or a concurrent PQC migration.
func (s *HostRollbackStore) PinReprotectPredecessor(connectorName, targetID, jobID, fingerprint string, certPEM, keyPEM []byte) error {
	connectorName, targetID, fingerprint, err := normalizeHostRollbackIdentity(connectorName, targetID, fingerprint)
	if err != nil {
		return err
	}
	if strings.TrimSpace(jobID) == "" || len(certPEM) == 0 || len(keyPEM) == 0 {
		return errors.New("relay: CA re-protection predecessor requires job, certificate, and key")
	}
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	state, err := s.load(connectorName, targetID)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if state != nil {
		defer wipeHostRollbackState(state)
		if state.PQCRunID != "" {
			return ErrHostRollbackStateMismatch
		}
		if state.ReprotectJobID != "" {
			pinned := state.ReprotectPinned
			if state.ReprotectJobID != jobID || pinned == nil || pinned.Fingerprint != fingerprint ||
				!bytes.Equal(pinned.CertPEM, certPEM) || !bytes.Equal(pinned.KeyPEM, keyPEM) {
				return ErrHostRollbackStateMismatch
			}
			return nil
		}
		if state.Active == nil || state.Active.Fingerprint != fingerprint ||
			!bytes.Equal(state.Active.CertPEM, certPEM) || !bytes.Equal(state.Active.KeyPEM, keyPEM) {
			return ErrHostRollbackStateMismatch
		}
		state.ReprotectJobID = jobID
		state.ReprotectPinned = cloneHostRollbackSnapshot(state.Active)
		return s.save(state)
	}
	state = &hostRollbackState{
		Version: hostRollbackStateVersion, TenantID: s.tenantID,
		Connector: connectorName, TargetID: targetID,
		ReprotectJobID: jobID,
		Active: &hostRollbackSnapshot{Fingerprint: fingerprint,
			CertPEM: append([]byte(nil), certPEM...), KeyPEM: append([]byte(nil), keyPEM...)},
	}
	state.ReprotectPinned = cloneHostRollbackSnapshot(state.Active)
	defer wipeHostRollbackState(state)
	return s.save(state)
}

// UseReprotectPredecessor lends the pinned bundle only while the target lock is
// held. The caller may sign a CSR inside the crypto boundary but must not keep
// or expose the borrowed private-key bytes after the callback returns.
func (s *HostRollbackStore) UseReprotectPredecessor(connectorName, targetID, jobID, fingerprint string, fn func(certPEM, keyPEM []byte) error) error {
	if fn == nil || strings.TrimSpace(jobID) == "" {
		return errors.New("relay: CA re-protection predecessor requires job and callback")
	}
	connectorName, targetID, fingerprint, err := normalizeHostRollbackIdentity(connectorName, targetID, fingerprint)
	if err != nil {
		return err
	}
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	state, err := s.load(connectorName, targetID)
	if errors.Is(err, fs.ErrNotExist) {
		return ErrHostRollbackPredecessorMissing
	}
	if err != nil {
		return err
	}
	defer wipeHostRollbackState(state)
	if state.ReprotectJobID != jobID || state.ReprotectPinned == nil || state.ReprotectPinned.Fingerprint != fingerprint {
		return ErrHostRollbackPredecessorMissing
	}
	return fn(state.ReprotectPinned.CertPEM, state.ReprotectPinned.KeyPEM)
}

// RestoreReprotect keeps the job pin until the signed result is accepted. A
// lost response can retry after a process restart without inventing history.
func (s *HostRollbackStore) RestoreReprotect(connectorName, targetID, jobID, fingerprint string, fn func(certPEM, keyPEM []byte) (bool, error)) error {
	if fn == nil || strings.TrimSpace(jobID) == "" {
		return errors.New("relay: CA re-protection restore requires job and callback")
	}
	connectorName, targetID, fingerprint, err := normalizeHostRollbackIdentity(connectorName, targetID, fingerprint)
	if err != nil {
		return err
	}
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	state, err := s.load(connectorName, targetID)
	if errors.Is(err, fs.ErrNotExist) {
		return ErrHostRollbackPredecessorMissing
	}
	if err != nil {
		return err
	}
	defer wipeHostRollbackState(state)
	if state.ReprotectJobID != jobID || state.ReprotectPinned == nil || state.ReprotectPinned.Fingerprint != fingerprint {
		return ErrHostRollbackPredecessorMissing
	}
	commit, err := fn(state.ReprotectPinned.CertPEM, state.ReprotectPinned.KeyPEM)
	if err != nil || !commit {
		return err
	}
	if state.Active.Fingerprint != fingerprint {
		wipeHostRollbackSnapshot(state.Previous)
		state.Previous = state.Active
		state.Active = cloneHostRollbackSnapshot(state.ReprotectPinned)
	}
	return s.save(state)
}

// FinalizeReprotect releases the original only after the caller has received a
// terminal signed result and independently verified the active leaf. Requiring
// both fingerprints prevents a stale job from clearing another target state.
func (s *HostRollbackStore) FinalizeReprotect(connectorName, targetID, jobID, predecessorFingerprint, activeFingerprint string) error {
	connectorName, targetID, predecessorFingerprint, err := normalizeHostRollbackIdentity(connectorName, targetID, predecessorFingerprint)
	if err != nil {
		return err
	}
	_, _, activeFingerprint, err = normalizeHostRollbackIdentity(connectorName, targetID, activeFingerprint)
	if err != nil {
		return err
	}
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	state, err := s.load(connectorName, targetID)
	if err != nil {
		return err
	}
	defer wipeHostRollbackState(state)
	if strings.TrimSpace(jobID) == "" || state.ReprotectJobID != jobID || state.ReprotectPinned == nil ||
		state.ReprotectPinned.Fingerprint != predecessorFingerprint || state.Active == nil || state.Active.Fingerprint != activeFingerprint {
		return ErrHostRollbackStateMismatch
	}
	wipeHostRollbackSnapshot(state.ReprotectPinned)
	state.ReprotectPinned = nil
	state.ReprotectJobID = ""
	wipeReprotectPending(state.ReprotectPending)
	state.ReprotectPending = nil
	return s.save(state)
}

func cloneHostRollbackSnapshot(in *hostRollbackSnapshot) *hostRollbackSnapshot {
	if in == nil {
		return nil
	}
	return &hostRollbackSnapshot{Fingerprint: in.Fingerprint,
		CertPEM: append([]byte(nil), in.CertPEM...), KeyPEM: append([]byte(nil), in.KeyPEM...)}
}

// NewHostRollbackStore prepares and validates one machine-local ledger root.
// It loads the sealing key only long enough to prove custody and length, then
// wipes it; operations load it into locked memory for milliseconds.
func NewHostRollbackStore(root, tenantID string) (*HostRollbackStore, error) {
	clean := filepath.Clean(strings.TrimSpace(root))
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return nil, errors.New("relay: host rollback store requires the enrolled tenant id")
	}
	if clean == "." || clean == string(os.PathSeparator) || !filepath.IsAbs(clean) {
		return nil, fmt.Errorf("relay: host rollback directory must be an absolute non-root path")
	}
	if err := os.MkdirAll(clean, 0o700); err != nil {
		return nil, fmt.Errorf("relay: create host rollback directory: %w", err)
	}
	if err := secretfile.SecurePrivateDirectory(clean); err != nil {
		return nil, fmt.Errorf("relay: secure host rollback directory: %w", err)
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return nil, fmt.Errorf("relay: inspect host rollback directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, errors.New("relay: host rollback directory is not a real directory")
	}
	keyPath := filepath.Join(clean, hostRollbackKeyFile)
	raw, err := secretfile.LoadOrCreate(keyPath, func() ([]byte, error) {
		return trstcrypto.RandomBytes(32)
	})
	if err != nil {
		return nil, fmt.Errorf("relay: initialize host rollback sealing key: %w", err)
	}
	defer secret.Wipe(raw)
	if len(raw) != 32 {
		return nil, errors.New("relay: host rollback sealing key has the wrong length")
	}
	folders, err := connector.OpenFolderMemory(filepath.Join(clean, "linked-folders.json"))
	if err != nil {
		return nil, fmt.Errorf("relay: read where the delivered folders led: %w", err)
	}
	store := &HostRollbackStore{root: clean, tenantID: tenantID, folders: folders}
	store.files = newManagedFiles(store)
	return store, nil
}

// RecordDeploy advances the bounded ledger after a host connector mutated the
// target successfully. A redelivery of the active fingerprint refreshes that
// slot without shifting generations; a new fingerprint moves active to the
// sole predecessor slot.
func (s *HostRollbackStore) RecordDeploy(connectorName, targetID, fingerprint string, certPEM, keyPEM []byte) error {
	return s.recordHostDeploy(connectorName, targetID, fingerprint, certPEM, keyPEM, nil, Job{})
}

// recordHostDeploy commits both generations under one lock and one save.
// A concurrent job that created the ledger first wins. No stale receipt
// may name a predecessor observed before the lock was acquired.
func (s *HostRollbackStore) recordHostDeploy(connectorName, targetID, fingerprint string, certPEM, keyPEM []byte, installed *adoptablePredecessor, job Job) error {
	if installed != nil {
		installed.retained = false
	}
	connectorName, targetID, fingerprint, err := normalizeHostRollbackIdentity(connectorName, targetID, fingerprint)
	if err != nil {
		return err
	}
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		return errors.New("relay: host rollback state requires certificate and private-key bytes")
	}
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()

	state, err := s.load(connectorName, targetID)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	adopt := state == nil && installed != nil && installed.ok && installed.fingerprint != fingerprint
	if state == nil {
		state = &hostRollbackState{
			Version: hostRollbackStateVersion, TenantID: s.tenantID,
			Connector: connectorName, TargetID: targetID,
		}
	}
	defer wipeHostRollbackState(state)
	next := &hostRollbackSnapshot{
		Fingerprint: fingerprint,
		CertPEM:     append([]byte(nil), certPEM...),
		KeyPEM:      append([]byte(nil), keyPEM...),
	}
	if state.Active != nil && state.Active.Fingerprint == fingerprint {
		if installed != nil && state.Previous != nil && state.Active.AdoptionJob != "" && state.Active.AdoptionJob == adoptionJobRef(job, state.Previous.Fingerprint) {
			if err := installed.recoverReceipt(state.Previous); err != nil {
				return err
			}
			next.AdoptionJob = state.Active.AdoptionJob
			adopt = true
		}
		wipeHostRollbackSnapshot(state.Active)
		state.Active = next
	} else {
		wipeHostRollbackSnapshot(state.Previous)
		state.Previous = state.Active
		state.Active = next
	}
	if adopt && state.Previous == nil {
		state.Previous = installed.snapshot()
		next.AdoptionJob = adoptionJobRef(job, installed.fingerprint)
	}
	if err := s.save(state); err != nil {
		return err
	}
	if adopt {
		installed.retained = true
	}
	return nil
}

// The attempt and lease change on redelivery. Bind the original job to its
// immutable request. The encrypted ledger already binds tenant and target.
func adoptionJobRef(job Job, prior string) string {
	if job.JobID <= 0 || job.Kind == "" || len(job.Payload) == 0 {
		return ""
	}
	return fmt.Sprintf("%d:%s:%s:%s", job.JobID, job.Kind, prior, trstcrypto.SHA256Hex(job.Payload))
}

func (a *adoptablePredecessor) snapshot() *hostRollbackSnapshot {
	return &hostRollbackSnapshot{Fingerprint: a.fingerprint, CertPEM: bytes.Clone(a.certPEM), KeyPEM: bytes.Clone(a.keyPEM)}
}

// Restore borrows the requested predecessor, under the per-target lock, for a
// caller that writes it, reloads the service, and reverifies the listener.
// Returning commit=true means that entire sequence succeeded, so the durable
// active/previous slots are swapped. A failed verification leaves the ledger
// unchanged so a retry can attempt the same known predecessor again.
func (s *HostRollbackStore) Restore(connectorName, targetID, fingerprint string, fn func(certPEM, keyPEM []byte) (commit bool, err error)) error {
	if fn == nil {
		return errors.New("relay: host rollback restore callback is required")
	}
	connectorName, targetID, fingerprint, err := normalizeHostRollbackIdentity(connectorName, targetID, fingerprint)
	if err != nil {
		return err
	}
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()

	state, err := s.load(connectorName, targetID)
	if errors.Is(err, fs.ErrNotExist) {
		return ErrHostRollbackPredecessorMissing
	}
	if err != nil {
		return err
	}
	defer wipeHostRollbackState(state)

	selected := state.Previous
	alreadyActive := state.Active != nil && state.Active.Fingerprint == fingerprint
	if alreadyActive {
		selected = state.Active
	}
	if selected == nil || selected.Fingerprint != fingerprint {
		return ErrHostRollbackPredecessorMissing
	}
	commit, err := fn(selected.CertPEM, selected.KeyPEM)
	if err != nil || !commit {
		return err
	}
	if alreadyActive {
		return nil
	}
	state.Active, state.Previous = state.Previous, state.Active
	return s.save(state)
}

// HasState reports whether this agent retains any snapshot for the target.
func (s *HostRollbackStore) HasState(connectorName, targetID string) (bool, error) {
	connectorName, targetID, _, err := normalizeHostRollbackIdentity(connectorName, targetID, "unused")
	if err != nil {
		return false, err
	}
	_, err = os.Lstat(s.statePath(connectorName, targetID))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// AdoptPredecessor records the pair that was installed on the host before this
// agent's first deploy as the retained predecessor (A45), so a rollback can
// restore what the operator had, not only what this agent deployed. It never
// displaces a predecessor this agent already retains and never adopts the
// active fingerprint itself.
func (s *HostRollbackStore) AdoptPredecessor(connectorName, targetID, fingerprint string, certPEM, keyPEM []byte) error {
	connectorName, targetID, fingerprint, err := normalizeHostRollbackIdentity(connectorName, targetID, fingerprint)
	if err != nil {
		return err
	}
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		return errors.New("relay: an adopted predecessor requires certificate and private-key bytes")
	}
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	state, err := s.load(connectorName, targetID)
	if err != nil {
		return err
	}
	defer wipeHostRollbackState(state)
	if state.Previous != nil || (state.Active != nil && state.Active.Fingerprint == fingerprint) {
		return nil
	}
	installed, err := installedPredecessor(connector.LocalOpsConfig{}, connectorName, fingerprint, certPEM, keyPEM)
	if err != nil {
		return err
	}
	defer installed.wipe()
	state.Previous = installed.snapshot()
	return s.save(state)
}

// PurgeFingerprint wipes every ledger snapshot that carries fingerprint (A49):
// the active slot, the retained predecessor and any PQC or re-protection pin.
// A rollback can then never reinstall the purged material. When the active
// slot is purged and a predecessor remains, the predecessor becomes the only
// restorable snapshot; when nothing remains the state file is removed. It
// reports whether any snapshot was wiped.
func (s *HostRollbackStore) PurgeFingerprint(connectorName, targetID, fingerprint string) (bool, error) {
	connectorName, targetID, fingerprint, err := normalizeHostRollbackIdentity(connectorName, targetID, fingerprint)
	if err != nil {
		return false, err
	}
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()

	state, err := s.load(connectorName, targetID)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer wipeHostRollbackState(state)
	wiped := false
	purge := func(slot **hostRollbackSnapshot) {
		if *slot == nil || (*slot).Fingerprint != fingerprint {
			return
		}
		wipeHostRollbackSnapshot(*slot)
		*slot = nil
		wiped = true
	}
	purge(&state.ReprotectPinned)
	purge(&state.PQCPinned)
	purge(&state.Previous)
	purge(&state.Active)
	if !wiped {
		return false, nil
	}
	if state.Active == nil {
		state.Active, state.Previous = state.Previous, nil
	}
	if state.Active == nil {
		if err := os.Remove(s.statePath(connectorName, targetID)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return true, err
		}
		return true, nil
	}
	return true, s.save(state)
}

func normalizeHostRollbackIdentity(connectorName, targetID, fingerprint string) (string, string, string, error) {
	connectorName = strings.TrimSpace(connectorName)
	targetID = strings.TrimSpace(targetID)
	fingerprint = strings.ToLower(strings.TrimSpace(fingerprint))
	fingerprint = strings.TrimPrefix(fingerprint, "sha256:")
	fingerprint = strings.ReplaceAll(fingerprint, ":", "")
	if connectorName == "" || targetID == "" || fingerprint == "" {
		return "", "", "", errors.New("relay: host rollback state requires connector, target id, and fingerprint")
	}
	return connectorName, targetID, fingerprint, nil
}

func (s *HostRollbackStore) targetLock(connectorName, targetID string) *sync.Mutex {
	value, _ := s.locks.LoadOrStore(s.tenantID+"\x00"+connectorName+"\x00"+targetID, &sync.Mutex{})
	return value.(*sync.Mutex)
}

func (s *HostRollbackStore) statePath(connectorName, targetID string) string {
	name := trstcrypto.SHA256Hex([]byte(s.tenantID + "\x00" + connectorName + "\x00" + targetID))
	return filepath.Join(s.root, name+".state")
}

func (s *HostRollbackStore) aad(connectorName, targetID string) []byte {
	return []byte("trstctl.host.rollback.v1\x00" + s.tenantID + "\x00" + connectorName + "\x00" + targetID)
}

func (s *HostRollbackStore) load(connectorName, targetID string) (*hostRollbackState, error) {
	ciphertext, err := secretfile.Load(s.statePath(connectorName, targetID))
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(ciphertext)
	var plaintext []byte
	if err := s.withKey(func(key []byte) error {
		var openErr error
		plaintext, openErr = trstcrypto.AESGCMOpen(key, ciphertext, s.aad(connectorName, targetID))
		return openErr
	}); err != nil {
		return nil, fmt.Errorf("relay: open host rollback state: %w", err)
	}
	defer secret.Wipe(plaintext)
	var state hostRollbackState
	if err := json.Unmarshal(plaintext, &state); err != nil {
		return nil, fmt.Errorf("relay: decode host rollback state: %w", err)
	}
	if state.Version != hostRollbackStateVersion || state.TenantID != s.tenantID ||
		state.Connector != connectorName || state.TargetID != targetID || state.Active == nil {
		wipeHostRollbackState(&state)
		return nil, ErrHostRollbackStateMismatch
	}
	return &state, nil
}

func (s *HostRollbackStore) save(state *hostRollbackState) error {
	plaintext, err := json.Marshal(state)
	if err != nil {
		return err
	}
	defer secret.Wipe(plaintext)
	var ciphertext []byte
	if err := s.withKey(func(key []byte) error {
		var sealErr error
		ciphertext, sealErr = trstcrypto.AESGCMSeal(key, plaintext, s.aad(state.Connector, state.TargetID))
		return sealErr
	}); err != nil {
		return fmt.Errorf("relay: seal host rollback state: %w", err)
	}
	defer secret.Wipe(ciphertext)
	return writeHostRollbackStateAtomic(s.statePath(state.Connector, state.TargetID), ciphertext)
}

func (s *HostRollbackStore) withKey(fn func([]byte) error) error {
	raw, err := secretfile.Load(filepath.Join(s.root, hostRollbackKeyFile))
	if err != nil {
		return err
	}
	buf, err := secret.NewFrom(raw)
	secret.Wipe(raw)
	if err != nil {
		return err
	}
	defer buf.Destroy()
	if buf.Len() != 32 {
		return errors.New("relay: host rollback sealing key has the wrong length")
	}
	return buf.Use(fn)
}

func writeHostRollbackStateAtomic(path string, ciphertext []byte) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".host-rollback-*") // #nosec G304 -- validated agent-local state directory (CWE-22)
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if err := secretfile.SecurePrivateFile(tmpName); err != nil {
		return err
	}
	if _, err := tmp.Write(ciphertext); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil { // #nosec G703 -- both paths are inside the validated agent-local state directory (CWE-22)
		return err
	}
	return nil
}

func wipeHostRollbackSnapshot(snapshot *hostRollbackSnapshot) {
	if snapshot == nil {
		return
	}
	secret.Wipe(snapshot.CertPEM)
	secret.Wipe(snapshot.KeyPEM)
	snapshot.CertPEM = nil
	snapshot.KeyPEM = nil
}

func wipeHostRollbackState(state *hostRollbackState) {
	if state == nil {
		return
	}
	wipeHostRollbackSnapshot(state.Active)
	if state.Previous != state.Active {
		wipeHostRollbackSnapshot(state.Previous)
	}
	if state.PQCPinned != state.Active && state.PQCPinned != state.Previous {
		wipeHostRollbackSnapshot(state.PQCPinned)
	}
	if state.ReprotectPinned != state.Active && state.ReprotectPinned != state.Previous && state.ReprotectPinned != state.PQCPinned {
		wipeHostRollbackSnapshot(state.ReprotectPinned)
	}
	wipePQCPending(state.PQCPending)
	wipeReprotectPending(state.ReprotectPending)
}
