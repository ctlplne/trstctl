// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

const (
	// offboardSweepWindow is how long after an offboarding the sweep still
	// checks that nothing of the person is left open.
	offboardSweepWindow = 24 * time.Hour
	// offboardSweepInterval spaces the sweep: it replays the tenant's SSH
	// issuance history, which is far costlier than the maintenance tick.
	offboardSweepInterval = 5 * time.Minute
	// offboardSessionPages bounds one call's passes over a person's live
	// sessions; each pass ends up to 100.
	offboardSessionPages = 10
)

// EndMemberAccess ends what an offboarded person still holds that the console
// session and API tokens do not cover. See api.MemberAccessEnder.
func (s *Server) EndMemberAccess(ctx context.Context, tenantID, subject, actor, reason, idempotencyKey string) (api.MemberAccessEnded, error) {
	ended, err := s.endMemberAccess(ctx, tenantID, subject, actor, reason, idempotencyKey)
	if ended.SSHCertificates > 0 {
		ended.SSHReach = s.SSHRevocationReach(ctx, tenantID)
	}
	return ended, err
}

func (s *Server) endMemberAccess(ctx context.Context, tenantID, subject, actor, reason, idempotencyKey string) (api.MemberAccessEnded, error) {
	if s.pam != nil {
		return s.pam.endMemberAccess(ctx, tenantID, subject, actor, reason, idempotencyKey)
	}
	// Without privileged access there are no sessions or responders, but the
	// person's requests and SSH certificates are still theirs to end.
	var ended api.MemberAccessEnded
	var err error
	ended.ApprovalRequests, err = s.orch.WithdrawOperationApprovalsRequestedBy(ctx, tenantID, subject)
	var projectErr error
	ended.SecretProjects, projectErr = s.orch.EndSecretProjectMemberships(ctx, tenantID, subject, memberActor(actor))
	if err == nil {
		err = projectErr
	}
	if s.protocols == nil || s.protocols.ssh == nil {
		return ended, err
	}
	why := memberOffboardedReason(reason)
	var sshErr error
	ended.SSHCertificates, sshErr = revokeMemberSSHCertificates(ctx, s.log, s.protocols.ssh, tenantID, []string{subject}, memberActor(actor), why, time.Now().UTC())
	if err == nil {
		err = sshErr
	}
	return ended, err
}

func memberActor(actor string) string {
	if strings.TrimSpace(actor) == "" {
		return "offboarding"
	}
	return actor
}

func memberOffboardedReason(reason string) string {
	why := "member offboarded"
	if r := strings.TrimSpace(reason); r != "" {
		why += ": " + r
	}
	return why
}

// endMemberAccess runs after the offboarding is recorded, so the person can
// open nothing new while it runs. Every step is repeatable: a stopped call is
// finished by a retry or by the sweep. The first failure is returned after the
// other steps ran, so one broken target does not keep the rest open.
func (s *pamService) endMemberAccess(ctx context.Context, tenantID, subject, actor, reason, idempotencyKey string) (api.MemberAccessEnded, error) {
	ended, first := s.endMemberRecords(ctx, tenantID, subject, actor, reason, idempotencyKey)
	var err error
	ended.SSHCertificates, err = revokeMemberSSHCertificates(ctx, s.log, s.sshProtocol, tenantID, []string{subject}, memberActor(actor),
		memberOffboardedReason(reason), s.clock().UTC())
	if first == nil {
		first = err
	}
	return ended, first
}

// endMemberRecords ends everything of a person's but their SSH certificates,
// which cost a replay of the issuance history and are ended in one pass for
// several people by the sweep.
func (s *pamService) endMemberRecords(ctx context.Context, tenantID, subject, actor, reason, idempotencyKey string) (api.MemberAccessEnded, error) {
	var ended api.MemberAccessEnded
	var first error
	keep := func(err error) {
		if err != nil && first == nil {
			first = err
		}
	}
	actor = memberActor(actor)
	why := memberOffboardedReason(reason)
	var err error
	ended.ApprovalRequests, err = s.orch.WithdrawOperationApprovalsRequestedBy(ctx, tenantID, subject)
	keep(err)
	ended.SecretProjects, err = s.orch.EndSecretProjectMemberships(ctx, tenantID, subject, actor)
	keep(err)
	ended.EmergencyResponders, err = s.removeEmergencyResponder(ctx, tenantID, subject, actor, why)
	keep(err)
	ended.PAMSessions, err = s.endMemberSessions(ctx, tenantID, subject, actor, why, idempotencyKey)
	keep(err)
	return ended, first
}

func (s *pamService) endMemberSessions(ctx context.Context, tenantID, subject, actor, reason, idempotencyKey string) (int, error) {
	ended := 0
	for range offboardSessionPages {
		live, err := s.store.ListLivePAMSessionsRequestedBy(ctx, tenantID, []string{subject}, 100)
		if err != nil || len(live) == 0 {
			return ended, err
		}
		for _, rec := range live {
			key := crypto.SHA256Hex([]byte("member-offboarded\x00" + idempotencyKey + "\x00" + rec.ID))
			_, err := s.RevokePAMSession(ctx, tenantID, rec.ID, actor, reason, key)
			if errors.Is(err, api.ErrPAMTerminal) {
				continue // it ended on its own meanwhile
			}
			if err != nil {
				return ended, fmt.Errorf("end session %s: %w", rec.ID, err)
			}
			ended++
		}
	}
	return ended, errors.New("server: the person has more live sessions than one call ends; repeat the call")
}

func (s *pamService) removeEmergencyResponder(ctx context.Context, tenantID, subject, actor, reason string) (int, error) {
	responders, err := s.store.ListPAMEmergencyResponders(ctx, tenantID)
	if err != nil || !slices.Contains(responders, subject) {
		return 0, err
	}
	if err := s.appendProject(ctx, tenantID, projections.EventPAMEmergencyResponderRemoved,
		projections.PAMEmergencyResponderRemoved{Subject: subject, Actor: actor, Reason: reason, At: s.clock().UTC()}); err != nil {
		return 0, err
	}
	return 1, nil
}

// memberSSHCertificate is the part of an ssh.cert.issued event the sweep reads.
type memberSSHCertificate struct {
	Type        string `json:"type"`
	KeyID       string `json:"key_id"`
	Serial      uint64 `json:"serial"`
	ValidBefore string `json:"valid_before"`
}

// revokeMemberSSHCertificates lists the person's unexpired SSH user
// certificates in the key revocation list. The certificates are known only
// from their issuance events, whose actor is the caller who asked for them.
// Revocation events carry a fixed ID per serial, so a repeated call adds
// nothing.
func revokeMemberSSHCertificates(ctx context.Context, log *events.Log, p *sshProtocol, tenantID string, subjects []string, actor, reason string, now time.Time) (int, error) {
	return revokeMemberSSHCertificatesFrom(ctx, log, p, tenantID, subjects, actor, reason, now, 1)
}

func revokeMemberSSHCertificatesFrom(ctx context.Context, log *events.Log, p *sshProtocol, tenantID string, subjects []string, actor, reason string, now time.Time, from uint64) (int, error) {
	if p == nil || p.tenantID != tenantID || log == nil {
		return 0, nil
	}
	if err := p.syncRevocations(ctx, true); err != nil {
		return 0, err
	}
	head, err := log.Snapshot(ctx)
	if err != nil {
		return 0, err
	}
	var open []memberSSHCertificate
	err = log.ReplayTenantTypesThrough(ctx, tenantID, from, head.LastSequence, []string{"ssh.cert.issued"}, func(e events.Event) error {
		if e.Actor == nil || !slices.Contains(subjects, e.Actor.Subject) {
			return nil
		}
		var cert memberSSHCertificate
		if json.Unmarshal(e.Data, &cert) != nil || cert.Type != "user" || cert.Serial == 0 {
			return nil
		}
		until, perr := time.Parse(time.RFC3339, cert.ValidBefore)
		if perr != nil || !until.After(now) || p.krl.IsRevoked(cert.Serial, "") {
			return nil
		}
		open = append(open, cert)
		return nil
	})
	if err != nil {
		return 0, err
	}
	revoker := events.ContextWithActor(ctx, events.Actor{Subject: actor})
	for _, cert := range open {
		data, err := json.Marshal(api.SSHRevokeCertificateRequest{Serial: cert.Serial, Reason: reason})
		if err != nil {
			return 0, err
		}
		id := uuid.NewSHA1(uuid.NameSpaceOID, []byte("member-offboarded-ssh\x00"+tenantID+"\x00"+strconv.FormatUint(cert.Serial, 10))).String()
		if _, err := log.Append(revoker, events.Event{ID: id, Type: eventSSHCertRevoked, TenantID: tenantID, Data: data}); err != nil {
			return 0, err
		}
	}
	if len(open) == 0 {
		return 0, nil
	}
	return len(open), p.syncRevocations(ctx, true)
}

// sweepOffboardedMembers finishes the offboardings a stopped process or a
// failed target left open, and covers members removed through the directory
// feed, which reaches the same state without this API call.
func (s *pamService) sweepOffboardedMembers(ctx context.Context) {
	now := s.clock()
	if !s.lastOffboardSweep.IsZero() && now.Sub(s.lastOffboardSweep) < offboardSweepInterval {
		return
	}
	s.lastOffboardSweep = now
	members, err := s.store.ListRecentlyOffboardedMembers(ctx, now.Add(-offboardSweepWindow), 500)
	if err != nil {
		return
	}
	byTenant := map[string][]string{}
	for _, m := range members {
		key := crypto.SHA256Hex([]byte("member-offboard-sweep\x00" + m.TenantID + "\x00" + m.Subject))
		_, _ = s.endMemberRecords(ctx, m.TenantID, m.Subject, m.OffboardedBy, "", key)
		byTenant[m.TenantID] = append(byTenant[m.TenantID], m.Subject)
	}
	for tenantID, subjects := range byTenant {
		s.sweepMemberSSHCertificates(ctx, tenantID, subjects, now.UTC())
	}
}

// sweepMemberSSHCertificates repeats the revocation for people offboarded
// recently, reading only what was issued since the last complete pass for them.
// The first pass after a start, or for a newly offboarded person, reads it all.
// Only the offboarding sweep calls it, and that runs one at a time.
func (s *pamService) sweepMemberSSHCertificates(ctx context.Context, tenantID string, subjects []string, now time.Time) {
	if s.log == nil || s.sshProtocol == nil || s.sshProtocol.tenantID != tenantID {
		return
	}
	head, err := s.log.LastSequence(ctx)
	if err != nil {
		return
	}
	from := head + 1
	for _, subject := range subjects {
		swept := s.offboardSweptThrough[tenantID+"\x00"+subject]
		if swept > head {
			swept = 0 // the history was restored to an earlier point
		}
		from = min(from, swept+1)
	}
	if _, err := revokeMemberSSHCertificatesFrom(ctx, s.log, s.sshProtocol, tenantID, subjects, "offboarding", memberOffboardedReason(""), now, from); err != nil {
		return
	}
	if s.offboardSweptThrough == nil {
		s.offboardSweptThrough = map[string]uint64{}
	}
	for _, subject := range subjects {
		s.offboardSweptThrough[tenantID+"\x00"+subject] = head
	}
}
