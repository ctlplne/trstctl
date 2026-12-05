// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/protocols/ssh"
)

// Signed KRL reset (C0463). An adopted revocation is otherwise permanent: a
// host refuses any list that stops revoking something its installed list
// revokes. A reset takes one adopted list back out. It is a signature, made
// offline with a key whose public half each host's operator pinned, over the
// tenant and the SHA-256 of that adoption's release list (exactly what the
// adoption added). This control plane holds no reset key: it checks the
// signature against the same public keys, records it, and serves it beside
// the KRL, and each host checks it again before it lets anything go.

const eventSSHKRLAdoptionReset = "ssh.krl.adoption.reset"

// maxSSHKRLResetsServed bounds the resets served beside the KRL; hosts read no
// more than this (sshkrl.maxResets).
const maxSSHKRLResetsServed = 64

// maxSSHKRLResetKeysBytes bounds the pinned reset keys file.
const maxSSHKRLResetKeysBytes = 64 << 10

var sshKRLResetNamespace = uuid.MustParse("b1f7a0f2-6c0c-4a8e-9f52-0c3e0f6f7d21")

// sshKRLResetEvent records one accepted reset.
type sshKRLResetEvent struct {
	AdoptionID    string    `json:"adoption_id"`
	ReleaseSHA256 string    `json:"release_sha256"`
	Reset         string    `json:"reset"` // base64 crypto.SignSSHKRLReset output
	NotAfter      time.Time `json:"not_after"`
	ResetBy       string    `json:"reset_by"`
}

// sshKRLRelease is one adopted list a reset took out.
type sshKRLRelease struct {
	list     *ssh.KRL
	reset    []byte
	notAfter time.Time
	resetBy  string
}

// sshKRLLayers is what the served list is the union of: this control plane's
// own revocations and each adopted list. The zero value is empty.
type sshKRLLayers struct {
	own      *ssh.KRL
	adopted  map[string]*ssh.KRL
	versions map[string]uint64 // adoption ID → predecessor version
	released map[string]sshKRLRelease
}

func (l *sshKRLLayers) ownList() *ssh.KRL {
	if l.own == nil {
		l.own = ssh.NewKRL()
	}
	return l.own
}

func (l *sshKRLLayers) adoptedList(id string) *ssh.KRL {
	if l.adopted == nil {
		l.adopted = map[string]*ssh.KRL{}
	}
	if l.adopted[id] == nil {
		l.adopted[id] = ssh.NewKRL()
	}
	return l.adopted[id]
}

func (l sshKRLLayers) clone() sshKRLLayers {
	out := sshKRLLayers{}
	if l.own != nil {
		out.own = l.own.Clone()
	}
	if l.adopted != nil {
		out.adopted = make(map[string]*ssh.KRL, len(l.adopted))
		for id, list := range l.adopted {
			out.adopted[id] = list.Clone()
		}
	}
	if l.versions != nil {
		out.versions = make(map[string]uint64, len(l.versions))
		for id, version := range l.versions {
			out.versions[id] = version
		}
	}
	if l.released != nil {
		// A released list never changes again, so the copy shares it.
		out.released = make(map[string]sshKRLRelease, len(l.released))
		for id, release := range l.released {
			out.released[id] = release
		}
	}
	return out
}

// served returns the union of the layers still in force.
func (l *sshKRLLayers) served() *ssh.KRL {
	out := l.ownList().Clone()
	for _, list := range l.adopted {
		out.Merge(list)
	}
	return out
}

// withReleased returns list plus everything a reset took out.
func (l sshKRLLayers) withReleased(list *ssh.KRL) *ssh.KRL {
	out := list.Clone()
	for _, release := range l.released {
		out.Merge(release.list)
	}
	return out
}

// applySSHKRLAdoptionReset takes one adopted list out of the served list and
// moves the version on. The signature was checked before the event was
// recorded; every host checks it again. Caller holds syncMu.
func (p *sshProtocol) applySSHKRLAdoptionReset(event events.Event) error {
	var reset sshKRLResetEvent
	if err := json.Unmarshal(event.Data, &reset); err != nil {
		return fmt.Errorf("decode %s event %d: %w", eventSSHKRLAdoptionReset, event.Sequence, err)
	}
	signature, err := base64.StdEncoding.DecodeString(reset.Reset)
	if err != nil || len(signature) == 0 || reset.AdoptionID == "" {
		return fmt.Errorf("decode %s event %d: invalid reset", eventSSHKRLAdoptionReset, event.Sequence)
	}
	if done, ok := p.layers.released[reset.AdoptionID]; ok {
		// A later reset for the same list only extends how long hosts that
		// were offline may still follow it.
		if reset.NotAfter.After(done.notAfter) {
			done.reset, done.notAfter, done.resetBy = signature, reset.NotAfter, reset.ResetBy
			p.layers.released[reset.AdoptionID] = done
		}
		return nil
	}
	list := p.layers.adopted[reset.AdoptionID]
	if list == nil {
		list = ssh.NewKRL() // a reset recorded for a list this history never adopted releases nothing
	}
	delete(p.layers.adopted, reset.AdoptionID)
	if p.layers.released == nil {
		p.layers.released = map[string]sshKRLRelease{}
	}
	p.layers.released[reset.AdoptionID] = sshKRLRelease{list: list, reset: signature, notAfter: reset.NotAfter, resetBy: reset.ResetBy}
	p.krl = p.layers.served()
	p.krlVersion.Add(1)
	return nil
}

// sshKRLResetBundle is one reset as hosts fetch it.
type sshKRLResetBundle struct {
	AdoptionID string    `json:"adoption_id"`
	Reset      string    `json:"reset"`   // base64
	Release    string    `json:"release"` // base64 OpenSSH binary KRL
	NotAfter   time.Time `json:"not_after"`
}

// resets returns the unexpired resets, newest expiry first.
func (p *sshProtocol) resets(now time.Time) []sshKRLResetBundle {
	p.syncMu.Lock()
	defer p.syncMu.Unlock()
	out := make([]sshKRLResetBundle, 0, len(p.layers.released))
	for id, release := range p.layers.released {
		if !release.notAfter.After(now) {
			continue
		}
		out = append(out, sshKRLResetBundle{AdoptionID: id, NotAfter: release.notAfter,
			Reset:   base64.StdEncoding.EncodeToString(release.reset),
			Release: base64.StdEncoding.EncodeToString(release.list.DistributeKRL(0))})
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].NotAfter.Equal(out[j].NotAfter) {
			return out[i].NotAfter.After(out[j].NotAfter)
		}
		return out[i].AdoptionID < out[j].AdoptionID
	})
	if len(out) > maxSSHKRLResetsServed {
		out = out[:maxSSHKRLResetsServed]
	}
	return out
}

// serveKRLResets serves the signed resets beside the KRL. They are public for
// the same reason the KRL is: a host reads them before it trusts anything,
// and each is useless without a key the host pins.
func (p *sshProtocol) serveKRLResets(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Trstctl-Tenant-ID", p.tenantID)
	ctx, cancel := context.WithTimeout(r.Context(), sshKRLSyncTimeout)
	defer cancel()
	if err := p.syncRevocations(ctx, false); err != nil {
		http.Error(w, "ssh: the revocation list cannot be brought up to date; keep the last KRL and retry", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Resets []sshKRLResetBundle `json:"resets"`
	}{Resets: p.resets(time.Now())})
}

// adoptions lists every adopted list and its state.
func (p *sshProtocol) adoptions() []api.SSHKRLAdoptionRecord {
	p.syncMu.Lock()
	defer p.syncMu.Unlock()
	out := make([]api.SSHKRLAdoptionRecord, 0, len(p.layers.adopted)+len(p.layers.released))
	for id, list := range p.layers.adopted {
		out = append(out, api.SSHKRLAdoptionRecord{ID: id, Status: api.SSHKRLAdoptionAdopted, PredecessorVersion: p.layers.versions[id],
			Entries: list.Count(), ReleaseSHA256: crypto.SHA256Hex(list.DistributeKRL(0))})
	}
	for id, release := range p.layers.released {
		notAfter := release.notAfter
		out = append(out, api.SSHKRLAdoptionRecord{ID: id, Status: api.SSHKRLAdoptionReset, PredecessorVersion: p.layers.versions[id],
			Entries: release.list.Count(), ReleaseSHA256: crypto.SHA256Hex(release.list.DistributeKRL(0)),
			ResetBy: release.resetBy, ResetNotAfter: &notAfter})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// release returns one adopted list's release list.
func (p *sshProtocol) release(id string) ([]byte, bool) {
	p.syncMu.Lock()
	defer p.syncMu.Unlock()
	if list := p.layers.adopted[id]; list != nil {
		return list.DistributeKRL(0), true
	}
	if release, ok := p.layers.released[id]; ok {
		return release.list.DistributeKRL(0), true
	}
	return nil, false
}

func validSSHKRLAdoptionID(id string) bool {
	raw, err := hex.DecodeString(id)
	return err == nil && len(raw) == 32 && strings.ToLower(id) == id
}

// SSHKRLAdoptions lists the predecessor lists this tenant adopted.
func (s *Server) SSHKRLAdoptions(ctx context.Context, tenantID string) (api.SSHKRLAdoptionList, error) {
	sp, err := s.sshWorkflowProtocol(tenantID)
	if err != nil {
		return api.SSHKRLAdoptionList{}, err
	}
	if err := sp.syncRevocations(ctx, true); err != nil {
		return api.SSHKRLAdoptionList{}, sshWorkflowUnavailable("the revocation list cannot be brought up to date", err)
	}
	return api.SSHKRLAdoptionList{Items: sp.adoptions(), ResetKeysConfigured: sp.resetKeysFile != ""}, nil
}

// SSHKRLAdoptionRecord returns one adoption with its release list: an OpenSSH
// binary KRL holding exactly what the adoption added. Its SHA-256 is what a
// reset signs.
func (s *Server) SSHKRLAdoptionRecord(ctx context.Context, tenantID, adoptionID string) (api.SSHKRLAdoptionRecord, error) {
	sp, err := s.sshWorkflowProtocol(tenantID)
	if err != nil {
		return api.SSHKRLAdoptionRecord{}, err
	}
	if !validSSHKRLAdoptionID(adoptionID) {
		return api.SSHKRLAdoptionRecord{}, fmt.Errorf("%w: an adoption is named by its list's SHA-256, 64 lower-case hex digits", api.ErrSSHWorkflowInvalid)
	}
	if err := sp.syncRevocations(ctx, true); err != nil {
		return api.SSHKRLAdoptionRecord{}, sshWorkflowUnavailable("the revocation list cannot be brought up to date", err)
	}
	release, ok := sp.release(adoptionID)
	if !ok {
		return api.SSHKRLAdoptionRecord{}, fmt.Errorf("%w: this tenant adopted no list with that SHA-256", api.ErrSSHWorkflowNotFound)
	}
	for _, record := range sp.adoptions() {
		if record.ID == adoptionID {
			record.Release = base64.StdEncoding.EncodeToString(release)
			return record, nil
		}
	}
	return api.SSHKRLAdoptionRecord{}, fmt.Errorf("%w: this tenant adopted no list with that SHA-256", api.ErrSSHWorkflowNotFound)
}

// ResetSSHKRLAdoption takes one adopted list out of the served KRL under a
// reset signed by a pinned key.
func (s *Server) ResetSSHKRLAdoption(ctx context.Context, tenantID, idempotencyKey string, input api.SSHKRLResetInput) (api.SSHKRLReset, error) {
	sp, err := s.sshWorkflowProtocol(tenantID)
	if err != nil {
		return api.SSHKRLReset{}, err
	}
	if input.Requester == "" {
		return api.SSHKRLReset{}, fmt.Errorf("%w: an authenticated requester is required", api.ErrSSHWorkflowRejected)
	}
	if idempotencyKey == "" {
		return api.SSHKRLReset{}, fmt.Errorf("%w: idempotency key is required", api.ErrSSHWorkflowInvalid)
	}
	if !validSSHKRLAdoptionID(input.AdoptionID) {
		return api.SSHKRLReset{}, fmt.Errorf("%w: an adoption is named by its list's SHA-256, 64 lower-case hex digits", api.ErrSSHWorkflowInvalid)
	}
	if sp.resetKeysFile == "" {
		return api.SSHKRLReset{}, fmt.Errorf("%w: no reset key is pinned, so no reset is accepted; set protocols.ssh_krl_reset_keys_file (TRSTCTL_PROTOCOLS_SSH_KRL_RESET_KEYS_FILE) to the public keys your hosts pin with --ssh-krl-reset-keys", api.ErrSSHWorkflowRejected)
	}
	keys, err := readSSHKRLResetKeys(sp.resetKeysFile)
	if err != nil {
		return api.SSHKRLReset{}, sshWorkflowUnavailable("the pinned SSH KRL reset keys cannot be read", err)
	}
	if err := sp.syncRevocations(ctx, true); err != nil {
		return api.SSHKRLReset{}, sshWorkflowUnavailable("the revocation list cannot be brought up to date", err)
	}
	release, ok := sp.release(input.AdoptionID)
	if !ok {
		return api.SSHKRLReset{}, fmt.Errorf("%w: this tenant adopted no list with that SHA-256", api.ErrSSHWorkflowNotFound)
	}
	releaseSHA := crypto.SHA256Hex(release)
	signed, notAfter, err := crypto.VerifySSHKRLReset(keys, tenantID, input.Reset, time.Now())
	if err != nil {
		return api.SSHKRLReset{}, fmt.Errorf("%w: the reset is not signed by a pinned reset key for this tenant, or it has lapsed", api.ErrSSHWorkflowRejected)
	}
	if hex.EncodeToString(signed) != releaseSHA {
		return api.SSHKRLReset{}, fmt.Errorf("%w: the reset covers a different release list; this adoption's release list has SHA-256 %s", api.ErrSSHWorkflowRejected, releaseSHA)
	}
	data, err := json.Marshal(sshKRLResetEvent{AdoptionID: input.AdoptionID, ReleaseSHA256: releaseSHA,
		Reset: base64.StdEncoding.EncodeToString(input.Reset), NotAfter: notAfter.UTC(), ResetBy: input.Requester})
	if err != nil {
		return api.SSHKRLReset{}, err
	}
	if s.log == nil {
		return api.SSHKRLReset{}, fmt.Errorf("%w: event log is unavailable", api.ErrSSHWorkflowUnavailable)
	}
	// The same reset records once. A new one for the same list, signed with
	// a later expiry, is recorded so hosts that were offline can still follow.
	id := uuid.NewSHA1(sshKRLResetNamespace, fmt.Appendf(nil, "%s\x00%s\x00%s", tenantID, input.AdoptionID, crypto.SHA256Hex(input.Reset))).String()
	if _, err := s.log.Append(ctx, events.Event{ID: id, Type: eventSSHKRLAdoptionReset, TenantID: tenantID, Data: data}); err != nil {
		return api.SSHKRLReset{}, err
	}
	if err := sp.syncRevocations(ctx, true); err != nil {
		return api.SSHKRLReset{}, sshWorkflowUnavailable("the reset is recorded and will be served once the event log is readable", err)
	}
	status, err := s.SSHStatus(ctx, tenantID)
	if err != nil {
		return api.SSHKRLReset{}, err
	}
	out := api.SSHKRLReset{AdoptionID: input.AdoptionID, ReleaseSHA256: releaseSHA, KRL: status}
	for _, record := range sp.adoptions() {
		if record.ID == input.AdoptionID && record.ResetNotAfter != nil {
			out.ResetNotAfter, out.ResetBy = *record.ResetNotAfter, record.ResetBy
		}
	}
	return out, nil
}

func readSSHKRLResetKeys(path string) ([]crypto.PublicKey, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxSSHKRLResetKeysBytes {
		return nil, errors.New("the reset keys file is not a regular file of at most 64 KiB")
	}
	data, err := os.ReadFile(path) // #nosec G304 -- operator-configured path, read-only public keys
	if err != nil {
		return nil, err
	}
	return crypto.ParseSSHKRLResetKeys(data)
}

// adopted reports whether the adoption is still in force.
func (p *sshProtocol) adopted(id string) bool {
	p.syncMu.Lock()
	defer p.syncMu.Unlock()
	return p.layers.adopted[id] != nil
}
