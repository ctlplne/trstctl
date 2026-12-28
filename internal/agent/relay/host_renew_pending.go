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
	"slices"
	"strconv"
	"strings"
	"time"

	trstcrypto "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/fsatomic"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/secretfile"
)

// hostRenewPending is separate from the predecessor ledger: first issuance has
// no Active predecessor, but its key must be durable before the first CSR RPC.
// A target has one pending job at a time; the outbox effect lane owns that order.
type hostRenewPending struct {
	JobID       int64  `json:"job_id"`
	Binding     string `json:"binding"`
	CSRDER      []byte `json:"csr_der"`
	KeyPEM      []byte `json:"key_pem"`
	CertPEM     []byte `json:"cert_pem,omitempty"`
	ChainPEM    []byte `json:"chain_pem,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	// RolloutRunID names the ordered rollout run that this key was made for.
	// Held says that the control plane has signed the request and taken the
	// sealed copies, and hands the certificate over when the run reaches the
	// switch, which may take days.
	RolloutRunID string `json:"rollout_run_id,omitempty"`
	Held         bool   `json:"held,omitempty"`
	// Copies are the sealed copies of this key that were made for receivers.
	Copies []copyMade `json:"copies,omitempty"`
}

func wipeHostRenewPending(p *hostRenewPending) {
	if p == nil {
		return
	}
	secret.Wipe(p.CSRDER)
	secret.Wipe(p.KeyPEM)
	secret.Wipe(p.CertPEM)
	secret.Wipe(p.ChainPEM)
}

func (s *HostRollbackStore) hostRenewPath(connectorName, targetID string) string {
	name := trstcrypto.SHA256Hex([]byte(s.tenantID + "\x00" + connectorName + "\x00" + targetID))
	return filepath.Join(s.root, name+".renew")
}

func (s *HostRollbackStore) hostRenewAAD(connectorName, targetID string) []byte {
	return []byte("trstctl.host.renew.v1\x00" + s.tenantID + "\x00" + connectorName + "\x00" + targetID)
}

// errHostRenewUndecodable marks a record whose bytes were read, with a sealing key that was
// read, and that do not open or decode. Any other failure to load a record is a passing fault.
var errHostRenewUndecodable = errors.New("relay: pending host renewal cannot be decoded")

func (s *HostRollbackStore) loadHostRenew(connectorName, targetID string) (*hostRenewPending, error) {
	ciphertext, err := secretfile.Load(s.hostRenewPath(connectorName, targetID))
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(ciphertext)
	var plaintext []byte
	var openErr error
	if err := s.withKey(func(key []byte) error {
		plaintext, openErr = trstcrypto.AESGCMOpen(key, ciphertext, s.hostRenewAAD(connectorName, targetID))
		return nil
	}); err != nil {
		return nil, err
	}
	if openErr != nil {
		return nil, fmt.Errorf("%w: open: %v", errHostRenewUndecodable, openErr)
	}
	defer secret.Wipe(plaintext)
	var pending hostRenewPending
	if err := json.Unmarshal(plaintext, &pending); err != nil {
		return nil, fmt.Errorf("%w: %v", errHostRenewUndecodable, err)
	}
	if pending.JobID <= 0 || len(pending.Binding) != 64 || len(pending.CSRDER) == 0 || len(pending.KeyPEM) == 0 {
		wipeHostRenewPending(&pending)
		return nil, fmt.Errorf("%w: %v", errHostRenewUndecodable, ErrHostRollbackStateMismatch)
	}
	return &pending, nil
}

func (s *HostRollbackStore) sealHostRenew(connectorName, targetID string, p *hostRenewPending) ([]byte, error) {
	plaintext, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(plaintext)
	var ciphertext []byte
	err = s.withKey(func(key []byte) error {
		var sealErr error
		ciphertext, sealErr = trstcrypto.AESGCMSeal(key, plaintext, s.hostRenewAAD(connectorName, targetID))
		return sealErr
	})
	return ciphertext, err
}

// LoadHostRenewPending returns owned, wipeable bytes. A different job or
// reviewed payload cannot borrow a key retained for the prior command.
func (s *HostRollbackStore) LoadHostRenewPending(connectorName, targetID string, jobID int64, binding string) (*hostRenewPending, error) {
	if connectorName == "" || targetID == "" || jobID <= 0 || len(binding) != 64 {
		return nil, ErrHostRollbackStateMismatch
	}
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	p, err := s.loadHostRenew(connectorName, targetID)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if p.JobID != jobID || p.Binding != binding {
		wipeHostRenewPending(p)
		return nil, ErrHostRollbackStateMismatch
	}
	return p, nil
}

// RecordHostRenewKey is the first-writer fence before asking the signer. The
// temporary file is fully synced, then hard-linked into the unique target slot;
// an existing slot cannot be replaced by a second process's different key.
func (s *HostRollbackStore) RecordHostRenewKey(connectorName, targetID string, jobID int64, binding string, csrDER, keyPEM []byte) error {
	if connectorName == "" || targetID == "" || jobID <= 0 || len(binding) != 64 || len(csrDER) == 0 || len(keyPEM) == 0 {
		return ErrHostRollbackStateMismatch
	}
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	prior, err := s.loadHostRenew(connectorName, targetID)
	if err == nil {
		defer wipeHostRenewPending(prior)
		if prior.JobID != jobID || prior.Binding != binding || !bytes.Equal(prior.CSRDER, csrDER) || !bytes.Equal(prior.KeyPEM, keyPEM) {
			return ErrHostRollbackStateMismatch
		}
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	p := &hostRenewPending{JobID: jobID, Binding: binding, CSRDER: csrDER, KeyPEM: keyPEM}
	ciphertext, err := s.sealHostRenew(connectorName, targetID, p)
	if err != nil {
		return err
	}
	defer secret.Wipe(ciphertext)
	tmp, err := os.CreateTemp(s.root, ".host-renew-*") // #nosec G304 -- validated agent-local state directory
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(ciphertext); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Link(tmp.Name(), s.hostRenewPath(connectorName, targetID)); err != nil { // #nosec G703 -- both paths are agent-owned fixed state paths
		if errors.Is(err, fs.ErrExist) {
			return ErrHostRollbackStateMismatch
		}
		return err
	}
	return syncHostRenewDirectory(s.root)
}

func (s *HostRollbackStore) RecordHostRenewCertificate(connectorName, targetID string, jobID int64, binding string, certPEM, chainPEM []byte, fingerprint string) error {
	if len(certPEM) == 0 || fingerprint == "" {
		return ErrHostRollbackStateMismatch
	}
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	p, err := s.loadHostRenew(connectorName, targetID)
	if err != nil {
		return err
	}
	defer wipeHostRenewPending(p)
	if p.JobID != jobID || p.Binding != binding {
		return ErrHostRollbackStateMismatch
	}
	if len(p.CertPEM) != 0 {
		if !bytes.Equal(p.CertPEM, certPEM) || !bytes.Equal(p.ChainPEM, chainPEM) || p.Fingerprint != fingerprint {
			return ErrHostRollbackStateMismatch
		}
		return nil
	}
	p.CertPEM, p.ChainPEM, p.Fingerprint = append([]byte(nil), certPEM...), append([]byte(nil), chainPEM...), fingerprint
	ciphertext, err := s.sealHostRenew(connectorName, targetID, p)
	if err != nil {
		return err
	}
	defer secret.Wipe(ciphertext)
	if err := writeHostRollbackStateAtomic(s.hostRenewPath(connectorName, targetID), ciphertext); err != nil {
		return err
	}
	return syncHostRenewDirectory(s.root)
}

func (s *HostRollbackStore) ClearHostRenewPending(connectorName, targetID string, jobID int64, binding, fingerprint string) error {
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	p, err := s.loadHostRenew(connectorName, targetID)
	// A report may be accepted, the slot cleared, and the process stopped
	// before its encrypted terminal observation is acknowledged. Retrying
	// that exact report must be able to finish this cleanup again.
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer wipeHostRenewPending(p)
	if p.JobID != jobID || p.Binding != binding || p.Fingerprint != fingerprint {
		return ErrHostRollbackStateMismatch
	}
	if err := os.Remove(s.hostRenewPath(connectorName, targetID)); err != nil { // #nosec G703 -- derived agent-owned state path
		return err
	}
	return syncHostRenewDirectory(s.root)
}

// ClearRolledBackHostRenewPending removes the pending slot a rolled-back
// successor left behind. A successor that failed its live gate keeps its sealed
// key so the SAME job can resume; once the control plane rolls that successor
// back the slot is stale, and leaving it would refuse every later host-generated
// job for the target as "another job's key". Only a slot whose certificate was
// signed is cleared, and only when it is the successor being undone (or the
// rollback names no successor): an unsigned key belongs to a job still in flight.
func (s *HostRollbackStore) ClearRolledBackHostRenewPending(connectorName, targetID, successorFingerprint string) error {
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	p, err := s.loadHostRenew(connectorName, targetID)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer wipeHostRenewPending(p)
	if p.Fingerprint == "" {
		return nil
	}
	if want := strings.TrimSpace(successorFingerprint); want != "" && !sameHostRollbackFingerprint(p.Fingerprint, want) {
		return nil
	}
	if err := os.Remove(s.hostRenewPath(connectorName, targetID)); err != nil { // #nosec G703 -- derived agent-owned state path
		return err
	}
	return syncHostRenewDirectory(s.root)
}

// ReleaseEndedHostRenewPending wipes the key a host renewal job left behind once
// the control plane has ended that job (A36 heal). A job that fails keeps its
// key so the SAME job can resume; when the control plane ends it instead (a
// retry superseded it, an operator cancelled it, it failed for good, or its
// certificate was installed but not confirmed), nothing can resume it. The next
// job for the target names the jobs that have ended, and only then is a slot
// one of them holds released.
//
// It makes no difference whether that job's certificate was signed. If it was
// installed, the key is in the service's files and in the predecessor ledger,
// which rollback uses; if it was not, no one serves it and the next renewal
// supersedes it. Keeping such a slot refused every later renewal for the target
// until someone deleted the file by hand.
//
// It reports whether a key was released. The current job's own slot and an open
// job's slot are left as they are, so the first-writer fence still refuses a
// different job.
func (s *HostRollbackStore) ReleaseEndedHostRenewPending(connectorName, targetID string, endedJobIDs []int64, currentJobID int64) (bool, error) {
	if connectorName == "" || targetID == "" || len(endedJobIDs) == 0 {
		return false, nil
	}
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	p, err := s.loadHostRenew(connectorName, targetID)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer wipeHostRenewPending(p)
	if !slices.Contains(endedJobIDs, p.JobID) || p.JobID == currentJobID {
		return false, nil
	}
	if err := os.Remove(s.hostRenewPath(connectorName, targetID)); err != nil { // #nosec G703 -- derived agent-owned state path
		return false, err
	}
	return true, syncHostRenewDirectory(s.root)
}

// ReleaseRetiredHostRenewPending removes the target's pending record when the
// control plane says the job that left it belonged to an identity that has
// left service. Unlike an ended job's record, it is removed even when its
// certificate was signed: that certificate must never be installed. The
// current job's own record is never touched.
func (s *HostRollbackStore) ReleaseRetiredHostRenewPending(connectorName, targetID string, retiredJobIDs []int64, currentJobID int64) (bool, error) {
	if connectorName == "" || targetID == "" || len(retiredJobIDs) == 0 {
		return false, nil
	}
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	p, err := s.loadHostRenew(connectorName, targetID)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer wipeHostRenewPending(p)
	if !slices.Contains(retiredJobIDs, p.JobID) || p.JobID == currentJobID {
		return false, nil
	}
	if err := os.Remove(s.hostRenewPath(connectorName, targetID)); err != nil { // #nosec G703 -- derived agent-owned state path
		return false, err
	}
	return true, syncHostRenewDirectory(s.root)
}

// syncHostRenewDirectory makes a pending record's create, replace or removal
// durable (a no-op on Windows; the record file is flushed before its rename).
func syncHostRenewDirectory(root string) error { return fsatomic.SyncDirectory(root) }

// hostRenewSlotStaleAfter is how long a key that no certificate was signed for keeps
// the target's slot against another job. Any job that could resume it has been
// claimed again long before.
const hostRenewSlotStaleAfter = time.Hour

// hostRenewSetAsideKeepFor is how long a record that was set aside stays on disk.
const hostRenewSetAsideKeepFor = 30 * 24 * time.Hour

// hostRenewHeldKeepFor is how long a key that waits for its rollout run keeps
// the slot when nothing more is heard of the run.
const hostRenewHeldKeepFor = 45 * 24 * time.Hour

const hostRenewSetAsideInfix = ".set-aside-"

// SetAsideRecord says which pending record SetAsideHostRenewPending moved away, and why.
type SetAsideRecord struct {
	JobID  int64  // zero when the record could not be read
	Reason string // "unreadable", "expired" or "stale"
	Path   string
}

// SetAsideHostRenewPending moves the target's pending record out of the slot when
// no job can use it, so that the current job is not refused for it. It is
// moved, not deleted: the key stays on this host under a name that says so.
//
// The record is set aside when it cannot be read (the sealing key was replaced, or
// the file is damaged), when the certificate signed for another job has ended and so
// can never be installed, or when it holds a key that no certificate was signed
// for and that has waited for over an hour. A record whose certificate can still
// be installed stays, and so does the current job's own.
func (s *HostRollbackStore) SetAsideHostRenewPending(connectorName, targetID string, currentJobID int64, now time.Time) (*SetAsideRecord, error) {
	if connectorName == "" || targetID == "" {
		return nil, nil
	}
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	path := s.hostRenewPath(connectorName, targetID)
	p, err := s.loadHostRenew(connectorName, targetID)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil && !errors.Is(err, errHostRenewUndecodable) {
		return nil, err
	}
	record := SetAsideRecord{Reason: "unreadable"}
	if err == nil {
		defer wipeHostRenewPending(p)
		reason, aside := hostRenewSetAsideReason(p, currentJobID, path, now)
		if !aside {
			return nil, nil
		}
		record.JobID, record.Reason = p.JobID, reason
	}
	record.Path = path + hostRenewSetAsideInfix + record.Reason + "-" + strconv.FormatInt(now.UTC().UnixNano(), 10)
	if err := os.Rename(path, record.Path); err != nil { // #nosec G703 -- both paths are agent-owned state paths
		return nil, err
	}
	return &record, syncHostRenewDirectory(s.root)
}

func hostRenewSetAsideReason(p *hostRenewPending, currentJobID int64, path string, now time.Time) (string, bool) {
	if p.JobID == currentJobID {
		return "", false
	}
	if len(p.CertPEM) != 0 {
		_, expired := expiredCertificate(p.CertPEM, now)
		return "expired", expired
	}
	if p.Held {
		// Its run releases it, or ends and says so.
		info, err := os.Stat(path)
		return "stale", err == nil && now.Sub(info.ModTime()) > hostRenewHeldKeepFor
	}
	info, err := os.Stat(path)
	return "stale", err == nil && now.Sub(info.ModTime()) > hostRenewSlotStaleAfter
}

// PruneSetAsideHostRenewPending removes records that were set aside long ago.
func (s *HostRollbackStore) PruneSetAsideHostRenewPending(now time.Time) error {
	entries, err := os.ReadDir(s.root)
	if err != nil {
		return err
	}
	var errs []error
	for _, entry := range entries {
		if !strings.Contains(entry.Name(), ".renew"+hostRenewSetAsideInfix) {
			continue
		}
		info, err := entry.Info()
		if err != nil || now.Sub(info.ModTime()) <= hostRenewSetAsideKeepFor {
			continue
		}
		if err := os.Remove(filepath.Join(s.root, entry.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// MarkHostRenewRollout records which rollout run the pending key belongs to,
// and whether the control plane holds its certificate back.
func (s *HostRollbackStore) MarkHostRenewRollout(connectorName, targetID string, jobID int64, binding, runID string, held bool) error {
	return s.updateHostRenew(connectorName, targetID, jobID, binding, func(p *hostRenewPending) {
		p.RolloutRunID, p.Held = runID, held
	})
}

// markHostRenewCopies records the copies of the pending key before they leave
// this host.
func (s *HostRollbackStore) markHostRenewCopies(connectorName, targetID string, jobID int64, binding string, made []copyMade) error {
	return s.updateHostRenew(connectorName, targetID, jobID, binding, func(p *hostRenewPending) { p.Copies = made })
}

func (s *HostRollbackStore) updateHostRenew(connectorName, targetID string, jobID int64, binding string, change func(*hostRenewPending)) error {
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	p, err := s.loadHostRenew(connectorName, targetID)
	if err != nil {
		return err
	}
	defer wipeHostRenewPending(p)
	if p.JobID != jobID || p.Binding != binding {
		return ErrHostRollbackStateMismatch
	}
	change(p)
	ciphertext, err := s.sealHostRenew(connectorName, targetID, p)
	if err != nil {
		return err
	}
	defer secret.Wipe(ciphertext)
	if err := writeHostRollbackStateAtomic(s.hostRenewPath(connectorName, targetID), ciphertext); err != nil {
		return err
	}
	return syncHostRenewDirectory(s.root)
}

// ForgetRolloutPending removes the pending key of a run that ended or was taken
// back before the switch.
func (s *HostRollbackStore) ForgetRolloutPending(connectorName, targetID, runID string) error {
	if connectorName == "" || targetID == "" || runID == "" {
		return nil
	}
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	p, err := s.loadHostRenew(connectorName, targetID)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer wipeHostRenewPending(p)
	if p.RolloutRunID != runID {
		return nil
	}
	if err := os.Remove(s.hostRenewPath(connectorName, targetID)); err != nil { // #nosec G703 -- derived agent-owned state path
		return err
	}
	return syncHostRenewDirectory(s.root)
}
