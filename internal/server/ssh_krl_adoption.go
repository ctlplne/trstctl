// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/agent/sshkrl"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/sshkeys"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/protocols/ssh"
	"trstctl.com/trstctl/internal/store"
)

// KRL adoption (A110). A host keeps its installed KRL until a replacement
// revokes everything it does and has a newer version. A restored or
// replacement control plane counts its own versions and knows nothing of its
// predecessor's revocations, so an operator carries the predecessor's list in:
// every revocation it holds is recorded here, under the CA the predecessor
// named or under any CA where it named none (C0463), and this control
// plane's KRL version moves past the predecessor's. Hosts then take
// the new list on their next poll.

const eventSSHKRLAdopted = "ssh.krl.adopted"

const (
	// maxSSHKRLAdoptionEntries bounds one adoption; each part is one event.
	maxSSHKRLAdoptionEntries = 100000
	// maxSSHKRLAdoptionPartBytes keeps each part's payload well under the
	// event log's message bound.
	maxSSHKRLAdoptionPartBytes = 256 << 10
	maxSSHKRLAdoptionPartItems = 1000
	// maxSSHKRLAdoptedVersion leaves headroom above an adopted version for this
	// control plane's own revocations, within a signed 64-bit integer.
	maxSSHKRLAdoptedVersion = 1 << 62
	maxSSHKRLKeyIDBytes     = 1024
	maxSSHKRLKeyBlobBytes   = 4096
	// maxSSHKRLSerialSpan bounds how many serials one adopted range may revoke.
	// An adopted entry is permanent and hosts refuse any list that drops it, so a
	// single 1..2^64-1 range would make the SSH CA unusable for good (C0463).
	maxSSHKRLSerialSpan = uint64(1) << 32
)

var sshKRLAdoptionNamespace = uuid.MustParse("4f0f6f39-5c43-4b1c-9b0e-2b9d0d6b8a11")

// sshKRLAdoptedEvent is one part of an adopted predecessor list.
type sshKRLAdoptedEvent struct {
	AdoptionID         string           `json:"adoption_id"` // SHA-256 of the adopted list
	PredecessorVersion uint64           `json:"predecessor_version"`
	Part               int              `json:"part"`
	Parts              int              `json:"parts"`
	SerialRanges       []sshSerialRange `json:"serial_ranges,omitempty"`
	KeyIDs             []string         `json:"key_ids,omitempty"`
	Keys               []string         `json:"keys,omitempty"`       // base64 SSH wire-format public keys
	KeySHA1            []string         `json:"key_sha1,omitempty"`   // hex
	KeySHA256          []string         `json:"key_sha256,omitempty"` // hex
	// Scopes holds what the predecessor revoked under one named CA (C0463).
	Scopes []sshKRLAdoptedScope `json:"scopes,omitempty"`
}

// sshKRLAdoptedScope is the part of an adopted list that applies to one CA.
type sshKRLAdoptedScope struct {
	CAKey        string           `json:"ca_key"` // base64 SSH wire-format public key
	SerialRanges []sshSerialRange `json:"serial_ranges,omitempty"`
	KeyIDs       []string         `json:"key_ids,omitempty"`
}

type sshSerialRange struct {
	Lo uint64 `json:"lo"`
	Hi uint64 `json:"hi"`
}

func (e sshKRLAdoptedEvent) entries() int {
	n := len(e.SerialRanges) + len(e.KeyIDs) + len(e.Keys) + len(e.KeySHA1) + len(e.KeySHA256)
	for _, scope := range e.Scopes {
		n += len(scope.SerialRanges) + len(scope.KeyIDs)
	}
	return n
}

// scope returns the part's entry for one CA, adding it.
func (e *sshKRLAdoptedEvent) scope(caKey string) *sshKRLAdoptedScope {
	if n := len(e.Scopes); n > 0 && e.Scopes[n-1].CAKey == caKey {
		return &e.Scopes[n-1]
	}
	e.Scopes = append(e.Scopes, sshKRLAdoptedScope{CAKey: caKey})
	return &e.Scopes[len(e.Scopes)-1]
}

// AdoptSSHKRL carries a predecessor's binary KRL into this control plane's
// list. Adopting a list this one already carries, at a newer version, records
// nothing.
//
// An adopted revocation is permanent, so one person does not adopt alone while
// a second admin exists (C0463): the first call opens an approval request and
// records nothing, and the call that names the approved request adopts. A
// tenant with one admin adopts on that operator's typed confirmation.
func (s *Server) AdoptSSHKRL(ctx context.Context, tenantID, idempotencyKey string, input api.SSHKRLAdoptionInput) (api.SSHKRLAdoption, error) {
	krl := input.KRL
	sp, err := s.sshWorkflowProtocol(tenantID)
	if err != nil {
		return api.SSHKRLAdoption{}, err
	}
	if input.Requester == "" {
		return api.SSHKRLAdoption{}, fmt.Errorf("%w: an authenticated requester is required", api.ErrSSHWorkflowRejected)
	}
	if idempotencyKey == "" {
		return api.SSHKRLAdoption{}, fmt.Errorf("%w: idempotency key is required", api.ErrSSHWorkflowInvalid)
	}
	predecessor, err := sshkrl.ParseRevocations(krl)
	if err != nil {
		return api.SSHKRLAdoption{}, fmt.Errorf("%w: the request body is not an OpenSSH binary KRL this control plane can carry: %v", api.ErrSSHWorkflowInvalid, err)
	}
	if predecessor.Version >= maxSSHKRLAdoptedVersion {
		return api.SSHKRLAdoption{}, fmt.Errorf("%w: the predecessor KRL version %d leaves no room for a newer list", api.ErrSSHWorkflowInvalid, predecessor.Version)
	}
	carried := predecessor.Carried()
	parts, err := sshKRLAdoptionParts(crypto.SHA256Hex(krl), predecessor.Version, carried)
	if err != nil {
		return api.SSHKRLAdoption{}, err
	}
	out := api.SSHKRLAdoption{
		PredecessorSHA256: crypto.SHA256Hex(krl), PredecessorVersion: predecessor.Version,
		Carried: api.SSHKRLAdoptionCarried{
			SerialRanges: len(carried.Serials), KeyIDs: len(carried.KeyIDs), Keys: len(carried.Keys),
			KeyHashes: len(carried.SHA1) + len(carried.SHA256), ScopedToCA: carried.ScopedEntries(),
		},
	}
	if err := sp.syncRevocations(ctx, true); err != nil {
		return api.SSHKRLAdoption{}, sshWorkflowUnavailable("the revocation list cannot be brought up to date", err)
	}
	served, err := sshkrl.ParseRevocations(sp.KRLBytes())
	if err != nil {
		return api.SSHKRLAdoption{}, sshWorkflowUnavailable("read the served KRL", err)
	}
	if _, ok := sp.release(out.PredecessorSHA256); ok && !sp.adopted(out.PredecessorSHA256) {
		return api.SSHKRLAdoption{}, fmt.Errorf("%w: this list was adopted and then reset; a reset list is not adopted again. Revoke what should stay revoked, or adopt a list with different content", api.ErrSSHWorkflowRejected)
	}
	if drop := served.Dropped(predecessor); drop.Empty() && served.Version > predecessor.Version {
		out.AlreadyCarried = true
		out.Status = api.SSHKRLAdoptionAdopted
	} else {
		authorized, pending, err := s.authorizeSSHKRLAdoption(ctx, tenantID, input, &out)
		if err != nil {
			return api.SSHKRLAdoption{}, err
		}
		if pending {
			status, err := s.SSHStatus(ctx, tenantID)
			if err != nil {
				return api.SSHKRLAdoption{}, err
			}
			out.KRL = status
			return out, nil
		}
		if err := s.orch.AuthorizeSSHKRLAdoption(ctx, tenantID, authorized); err != nil {
			return api.SSHKRLAdoption{}, err
		}
		out.Status = api.SSHKRLAdoptionAdopted
		for _, part := range parts {
			data, err := json.Marshal(part)
			if err != nil {
				return api.SSHKRLAdoption{}, err
			}
			id := uuid.NewSHA1(sshKRLAdoptionNamespace, fmt.Appendf(nil, "%s\x00%s\x00%d", tenantID, part.AdoptionID, part.Part)).String()
			if _, err := s.appendSSHKRLAdoptionPart(ctx, tenantID, id, data); err != nil {
				return api.SSHKRLAdoption{}, err
			}
		}
		out.Parts = len(parts)
		if err := sp.syncRevocations(ctx, true); err != nil {
			return api.SSHKRLAdoption{}, sshWorkflowUnavailable("the adoption is recorded and will be listed once the event log is readable", err)
		}
	}
	status, err := s.SSHStatus(ctx, tenantID)
	if err != nil {
		return api.SSHKRLAdoption{}, err
	}
	out.KRL = status
	return out, nil
}

// sshKRLAdoptionApprovalTTL is how long a second admin has to review one list.
const sshKRLAdoptionApprovalTTL = 24 * time.Hour

// authorizeSSHKRLAdoption decides who must allow this adoption. pending is
// true when a second admin's approval is still needed: out then names the
// request and nothing is recorded.
func (s *Server) authorizeSSHKRLAdoption(ctx context.Context, tenantID string, input api.SSHKRLAdoptionInput, out *api.SSHKRLAdoption) (projections.SSHKRLAdoptionAuthorized, bool, error) {
	var none projections.SSHKRLAdoptionAuthorized
	if s.orch == nil || s.store == nil {
		return none, false, sshWorkflowUnavailable("KRL adoption needs the approval store", errors.New("not configured"))
	}
	adoptionID := out.PredecessorSHA256
	admins, err := s.store.ListTenantMembersByRole(ctx, tenantID, "admin")
	if err != nil {
		return none, false, sshWorkflowUnavailable("the tenant's admins cannot be read", err)
	}
	authorized := projections.SSHKRLAdoptionAuthorized{
		ID:         orchestrator.SSHKRLAdoptionAuthorizationID(tenantID, adoptionID, input.Requester),
		AdoptionID: adoptionID, PredecessorVersion: out.PredecessorVersion,
		RequestedBy: input.Requester, Admins: len(admins),
	}
	if len(admins) < 2 {
		// No second admin exists to approve. The operator repeats the list's
		// SHA-256 so a permanent change is never one stray request.
		if input.ApprovalRequestID != "" {
			return none, false, fmt.Errorf("%w: this tenant has one admin, so there is no approval to name; adopt alone by repeating the list's SHA-256 as confirm_sha256", api.ErrSSHWorkflowInvalid)
		}
		if !strings.EqualFold(strings.TrimSpace(input.ConfirmSHA256), adoptionID) {
			return none, false, fmt.Errorf("%w: adopted revocations are permanent and this tenant has no second admin to approve them; to adopt alone, repeat this list's SHA-256 as confirm_sha256=%s", api.ErrSSHWorkflowInvalid, adoptionID)
		}
		authorized.SoleOperator = true
		out.SoleOperator = true
		return authorized, false, nil
	}
	if input.ConfirmSHA256 != "" {
		return none, false, fmt.Errorf("%w: this tenant has %d admins, so a second admin approves the adoption; confirm_sha256 is for a tenant with one", api.ErrSSHWorkflowInvalid, len(admins))
	}
	intent := orchestrator.OperationApprovalIntent{
		ResourceKind: projections.SSHKRLAdoptionApprovalKind, ResourceID: projections.SSHKRLAdoptionResourceID(adoptionID),
		ResourceName: fmt.Sprintf("SSH KRL version %d", out.PredecessorVersion), Action: projections.SSHKRLAdoptionApprovalAction,
		Requester: input.Requester, FromState: "proposed", ToState: "adopted", TargetVersion: 1,
		Reason: fmt.Sprintf("Adopt a predecessor SSH KRL for good: %d serial ranges, %d key IDs, %d keys, %d key hashes, %d entries under a named CA.",
			out.Carried.SerialRanges, out.Carried.KeyIDs, out.Carried.Keys, out.Carried.KeyHashes, out.Carried.ScopedToCA),
		EvidenceRefs: []string{adoptionID}, RequiredApprovals: 1, TTL: sshKRLAdoptionApprovalTTL,
	}
	var request store.OperationApprovalRequest
	if input.ApprovalRequestID == "" {
		request, err = s.orch.EnsureOperationApprovalRequest(ctx, tenantID, intent)
		if err != nil {
			return none, false, err
		}
	} else {
		id, parseErr := uuid.Parse(input.ApprovalRequestID)
		if parseErr != nil || id == uuid.Nil {
			return none, false, store.ErrApprovalRequestNotFound
		}
		request, err = s.store.GetOperationApproval(ctx, tenantID, id.String())
		if err != nil {
			return none, false, err
		}
		if request.Requester != input.Requester || request.ResourceKind != intent.ResourceKind ||
			request.ResourceID != intent.ResourceID || request.Action != intent.Action {
			return none, false, store.ErrApprovalDigestMismatch
		}
	}
	out.ApprovalRequestID, out.ApprovalIntentDigest = request.ID, request.IntentDigest
	out.RequiredApprovals, out.ApprovalCount = request.RequiredApprovals, request.ApprovalCount
	approved := request.ApprovalCount >= request.RequiredApprovals &&
		(request.Status == store.ApprovalStatusApproved || request.Status == store.ApprovalStatusConsumed)
	if input.ApprovalRequestID == "" || !approved {
		if input.ApprovalRequestID != "" && request.Status != store.ApprovalStatusPending {
			return none, false, fmt.Errorf("%w: approval request %s is %s; send the list again without approval_request_id to open a new one", api.ErrSSHWorkflowRejected, request.ID, request.Status)
		}
		out.Status = api.SSHKRLAdoptionPendingApproval
		return none, true, nil
	}
	use, err := store.OperationApprovalUseFromRequest(request)
	if err != nil {
		return none, false, err
	}
	authorized.Approval = &use
	return authorized, false, nil
}

func (s *Server) appendSSHKRLAdoptionPart(ctx context.Context, tenantID, id string, data []byte) (events.Event, error) {
	if s == nil || s.log == nil {
		return events.Event{}, fmt.Errorf("%w: event log is unavailable", api.ErrSSHWorkflowUnavailable)
	}
	return s.log.Append(ctx, events.Event{ID: id, Type: eventSSHKRLAdopted, TenantID: tenantID, Data: data})
}

// sshKRLAdoptionParts validates what a list carries and splits it into event
// parts. Everything is checked before the first part is recorded: an adopted
// entry is permanent, and one OpenSSH cannot read would make every host refuse
// the whole list.
func sshKRLAdoptionParts(adoptionID string, version uint64, carried sshkrl.Carried) ([]sshKRLAdoptedEvent, error) {
	total := len(carried.Serials) + len(carried.KeyIDs) + len(carried.Keys) + len(carried.SHA1) + len(carried.SHA256) + carried.ScopedEntries()
	if total > maxSSHKRLAdoptionEntries {
		return nil, fmt.Errorf("%w: the predecessor KRL holds %d revocation entries; at most %d can be adopted at once", api.ErrSSHWorkflowInvalid, total, maxSSHKRLAdoptionEntries)
	}
	checkCerts := func(serials []sshkrl.SerialRange, keyIDs []string) error {
		for _, r := range serials {
			if r.Hi < r.Lo || r.Hi-r.Lo >= maxSSHKRLSerialSpan {
				return fmt.Errorf("%w: a predecessor serial range revokes more than %d serials, which would be permanent for every certificate in the range; split it to the serials actually revoked", api.ErrSSHWorkflowInvalid, maxSSHKRLSerialSpan)
			}
		}
		for _, id := range keyIDs {
			if len(id) > maxSSHKRLKeyIDBytes || !utf8.ValidString(id) {
				return fmt.Errorf("%w: a predecessor key ID is longer than %d bytes or not UTF-8, so it cannot be carried exactly", api.ErrSSHWorkflowInvalid, maxSSHKRLKeyIDBytes)
			}
		}
		return nil
	}
	if err := checkCerts(carried.Serials, carried.KeyIDs); err != nil {
		return nil, err
	}
	for _, scope := range carried.Scoped {
		if len(scope.CAKey) > maxSSHKRLKeyBlobBytes {
			return nil, fmt.Errorf("%w: a CA key in the predecessor KRL is larger than %d bytes", api.ErrSSHWorkflowInvalid, maxSSHKRLKeyBlobBytes)
		}
		if _, err := sshkeys.ParseWireKey(scope.CAKey); err != nil {
			return nil, fmt.Errorf("%w: the predecessor KRL scopes revocations to a CA that is not an SSH public key: %v", api.ErrSSHWorkflowInvalid, err)
		}
		if err := checkCerts(scope.Serials, scope.KeyIDs); err != nil {
			return nil, err
		}
	}
	for _, blob := range carried.Keys {
		if len(blob) > maxSSHKRLKeyBlobBytes {
			return nil, fmt.Errorf("%w: a revoked key in the predecessor KRL is larger than %d bytes", api.ErrSSHWorkflowInvalid, maxSSHKRLKeyBlobBytes)
		}
		if _, err := sshkeys.ParseWireKey(blob); err != nil {
			return nil, fmt.Errorf("%w: the predecessor KRL revokes an entry that is not an SSH public key: %v", api.ErrSSHWorkflowInvalid, err)
		}
	}
	var parts []sshKRLAdoptedEvent
	current := sshKRLAdoptedEvent{AdoptionID: adoptionID, PredecessorVersion: version}
	size := 0
	add := func(n int, put func(*sshKRLAdoptedEvent)) {
		if current.entries() > 0 && (size+n > maxSSHKRLAdoptionPartBytes || current.entries() >= maxSSHKRLAdoptionPartItems) {
			parts = append(parts, current)
			current = sshKRLAdoptedEvent{AdoptionID: adoptionID, PredecessorVersion: version}
			size = 0
		}
		put(&current)
		size += n
	}
	for _, r := range carried.Serials {
		add(48, func(e *sshKRLAdoptedEvent) {
			e.SerialRanges = append(e.SerialRanges, sshSerialRange{Lo: r.Lo, Hi: r.Hi})
		})
	}
	for _, id := range carried.KeyIDs {
		encoded, _ := json.Marshal(id)
		add(len(encoded)+1, func(e *sshKRLAdoptedEvent) { e.KeyIDs = append(e.KeyIDs, id) })
	}
	for _, scope := range carried.Scoped {
		ca := base64.StdEncoding.EncodeToString(scope.CAKey)
		// Each part that holds entries for this CA repeats its key.
		for _, r := range scope.Serials {
			add(48+len(ca), func(e *sshKRLAdoptedEvent) {
				entry := e.scope(ca)
				entry.SerialRanges = append(entry.SerialRanges, sshSerialRange{Lo: r.Lo, Hi: r.Hi})
			})
		}
		for _, id := range scope.KeyIDs {
			encoded, _ := json.Marshal(id)
			add(len(encoded)+1+len(ca), func(e *sshKRLAdoptedEvent) {
				entry := e.scope(ca)
				entry.KeyIDs = append(entry.KeyIDs, id)
			})
		}
	}
	for _, blob := range carried.Keys {
		encoded := base64.StdEncoding.EncodeToString(blob)
		add(len(encoded)+3, func(e *sshKRLAdoptedEvent) { e.Keys = append(e.Keys, encoded) })
	}
	for _, hash := range carried.SHA1 {
		add(43, func(e *sshKRLAdoptedEvent) { e.KeySHA1 = append(e.KeySHA1, hex.EncodeToString(hash)) })
	}
	for _, hash := range carried.SHA256 {
		add(67, func(e *sshKRLAdoptedEvent) { e.KeySHA256 = append(e.KeySHA256, hex.EncodeToString(hash)) })
	}
	// A list that revokes nothing still records one part, so its version moves
	// this control plane's list past the predecessor's.
	parts = append(parts, current)
	for i := range parts {
		parts[i].Part, parts[i].Parts = i+1, len(parts)
	}
	return parts, nil
}

// applySSHKRLAdoption applies one adopted part to the served list and moves
// its version past the predecessor's. Caller holds syncMu.
func (p *sshProtocol) applySSHKRLAdoption(event events.Event) error {
	var part sshKRLAdoptedEvent
	if err := json.Unmarshal(event.Data, &part); err != nil {
		return fmt.Errorf("decode %s event %d: %w", eventSSHKRLAdopted, event.Sequence, err)
	}
	ranges := make([][2]uint64, 0, len(part.SerialRanges))
	for _, r := range part.SerialRanges {
		if r.Lo == 0 || r.Lo > r.Hi {
			return fmt.Errorf("decode %s event %d: invalid serial range", eventSSHKRLAdopted, event.Sequence)
		}
		ranges = append(ranges, [2]uint64{r.Lo, r.Hi})
	}
	keys := make([][]byte, 0, len(part.Keys))
	for _, encoded := range part.Keys {
		blob, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(blob) == 0 {
			return fmt.Errorf("decode %s event %d: invalid key", eventSSHKRLAdopted, event.Sequence)
		}
		keys = append(keys, blob)
	}
	hashes := func(values []string, size int) ([][]byte, error) {
		out := make([][]byte, 0, len(values))
		for _, value := range values {
			hash, err := hex.DecodeString(value)
			if err != nil || len(hash) != size {
				return nil, fmt.Errorf("decode %s event %d: invalid key hash", eventSSHKRLAdopted, event.Sequence)
			}
			out = append(out, hash)
		}
		return out, nil
	}
	sha1s, err := hashes(part.KeySHA1, 20)
	if err != nil {
		return err
	}
	sha256s, err := hashes(part.KeySHA256, 32)
	if err != nil {
		return err
	}
	for _, id := range part.KeyIDs {
		if events.ContainsPrivacyErasurePlaceholder(id) {
			return fmt.Errorf("decode %s event %d: key_id is not a durable revocation selector", eventSSHKRLAdopted, event.Sequence)
		}
	}
	type scopedPart struct {
		caKey  []byte
		ranges [][2]uint64
		keyIDs []string
	}
	scopes := make([]scopedPart, 0, len(part.Scopes))
	for _, scope := range part.Scopes {
		caKey, err := base64.StdEncoding.DecodeString(scope.CAKey)
		if err != nil || len(caKey) == 0 {
			return fmt.Errorf("decode %s event %d: invalid CA key", eventSSHKRLAdopted, event.Sequence)
		}
		entry := scopedPart{caKey: caKey, keyIDs: scope.KeyIDs}
		for _, r := range scope.SerialRanges {
			if r.Lo == 0 || r.Lo > r.Hi {
				return fmt.Errorf("decode %s event %d: invalid serial range", eventSSHKRLAdopted, event.Sequence)
			}
			entry.ranges = append(entry.ranges, [2]uint64{r.Lo, r.Hi})
		}
		for _, id := range scope.KeyIDs {
			if events.ContainsPrivacyErasurePlaceholder(id) {
				return fmt.Errorf("decode %s event %d: key_id is not a durable revocation selector", eventSSHKRLAdopted, event.Sequence)
			}
		}
		scopes = append(scopes, entry)
	}
	if part.PredecessorVersion >= maxSSHKRLAdoptedVersion {
		return fmt.Errorf("decode %s event %d: predecessor version out of range", eventSSHKRLAdopted, event.Sequence)
	}
	if _, reset := p.layers.released[part.AdoptionID]; reset {
		return nil // a list that was reset does not come back
	}
	if p.layers.versions == nil {
		p.layers.versions = map[string]uint64{}
	}
	p.layers.versions[part.AdoptionID] = part.PredecessorVersion
	for _, list := range []*ssh.KRL{p.krl, p.layers.adoptedList(part.AdoptionID)} {
		for _, scope := range scopes {
			list.RevokeSerialRangesForCA(scope.caKey, scope.ranges)
			for _, id := range scope.keyIDs {
				list.RevokeKeyIDForCA(scope.caKey, id)
			}
		}
		list.RevokeSerialRanges(ranges)
		for _, id := range part.KeyIDs {
			list.RevokeKeyID(id)
		}
		for _, blob := range keys {
			list.RevokeKey(blob)
		}
		for _, hash := range sha1s {
			list.RevokeKeySHA1(hash)
		}
		for _, hash := range sha256s {
			list.RevokeKeySHA256(hash)
		}
	}
	if part.PredecessorVersion > p.krlVersion.Load() {
		p.krlVersion.Store(part.PredecessorVersion)
	}
	p.krlVersion.Add(1)
	return nil
}
