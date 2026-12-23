// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// AgentCertificateBinding is a read projection of a CA-issued enrollment or
// authenticated renewal. It contains public certificate metadata only.
type AgentCertificateBinding struct {
	TenantID, AgentID, Serial, Fingerprint string
	NotAfter                               time.Time
	EventSeq                               uint64
	// ParentSerial is the serial this certificate was renewed from; empty for
	// an enrollment (C0296).
	ParentSerial string
}

var ErrAgentNameAlreadyEnrolled = errors.New("agent name already has a live enrollment")

// AgentCertificateRef names one certificate of an agent.
type AgentCertificateRef struct {
	Serial      string
	Fingerprint string
}

// AgentCertificatesEnded reports whether an agent that was enrolled before has no working
// certificate left: each one has ended or is revoked. Its latest certificate names the
// state it can be enrolled again from. An offboarded agent stays offboarded.
func (s *Store) AgentCertificatesEnded(ctx context.Context, tenantID, agentID string) (latestSerial string, ended bool, err error) {
	offboarded, err := s.AgentOffboarded(ctx, tenantID, agentID)
	if err != nil || offboarded {
		return "", false, err
	}
	latest, working, err := s.agentCertificates(ctx, tenantID, agentID)
	if err != nil || latest.Serial == "" || len(working) > 0 {
		return "", false, err
	}
	return latest.Serial, true, nil
}

// WorkingAgentCertificates returns the certificates of an agent that have neither ended
// nor been revoked, newest first. Two work at a time after each renewal.
func (s *Store) WorkingAgentCertificates(ctx context.Context, tenantID, agentID string) ([]AgentCertificateRef, error) {
	_, working, err := s.agentCertificates(ctx, tenantID, agentID)
	return working, err
}

func (s *Store) agentCertificates(ctx context.Context, tenantID, agentID string) (latest AgentCertificateRef, working []AgentCertificateRef, err error) {
	var live []AgentCertificateRef
	if err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT serial, fingerprint, not_after > now() FROM agent_certificate_bindings
			 WHERE tenant_id=$1 AND agent_id=$2 ORDER BY event_seq DESC`, tenantID, agentID)
		if err != nil {
			return err
		}
		var c AgentCertificateRef
		var valid bool
		_, err = pgx.ForEachRow(rows, []any{&c.Serial, &c.Fingerprint, &valid}, func() error {
			if latest.Serial == "" {
				latest = c
			}
			if valid {
				live = append(live, c)
			}
			return nil
		})
		return err
	}); err != nil {
		return AgentCertificateRef{}, nil, err
	}
	for _, c := range live {
		revoked, err := s.AgentCertRevoked(ctx, tenantID, agentID, c.Serial, c.Fingerprint)
		if err != nil {
			return AgentCertificateRef{}, nil, err
		}
		if !revoked {
			working = append(working, c)
		}
	}
	return latest, working, nil
}

func (s *Store) AgentNameAvailableForEnrollment(ctx context.Context, tenantID, agentID string) (bool, error) {
	var occupied bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (
            SELECT 1 FROM agent_certificate_bindings
             WHERE tenant_id=$1 AND agent_id=$2 AND not_after > now()
        ) OR EXISTS (
            SELECT 1 FROM agents
			 WHERE tenant_id=$1 AND id=$2
        )`, tenantID, agentID).Scan(&occupied)
	})
	return !occupied, err
}

// AgentCertificateMatches checks the exact CA-issued certificate for names
// enrolled since this projection was introduced. A missing binding requires
// source-event proof before a legacy certificate can use the agent channel.
func (s *Store) AgentCertificateMatches(ctx context.Context, tenantID, agentID, serial, fingerprint string) (bound, matches bool, err error) {
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (
            SELECT 1 FROM agent_certificate_bindings WHERE tenant_id=$1 AND agent_id=$2
        ), EXISTS (
            SELECT 1 FROM agent_certificate_bindings
             WHERE tenant_id=$1 AND agent_id=$2 AND serial=$3 AND fingerprint=$4 AND not_after > now()
        )`, tenantID, agentID, strings.ToLower(serial), strings.ToLower(fingerprint)).Scan(&bound, &matches)
	})
	return
}

// AgentCertificateLatest reports whether this exact certificate is the last one the agent
// was given, and ended after endedAfter if it has ended.
func (s *Store) AgentCertificateLatest(ctx context.Context, tenantID, agentID, serial, fingerprint string, endedAfter time.Time) (latest bool, err error) {
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (
            SELECT 1 FROM agent_certificate_bindings b
             WHERE b.tenant_id=$1 AND b.agent_id=$2 AND b.serial=$3 AND b.fingerprint=$4 AND b.not_after > $5
               AND NOT EXISTS (SELECT 1 FROM agent_certificate_bindings later
                                WHERE later.tenant_id=$1 AND later.agent_id=$2 AND later.event_seq > b.event_seq)
        )`, tenantID, agentID, strings.ToLower(serial), strings.ToLower(fingerprint), endedAfter).Scan(&latest)
	})
	return latest, err
}

// AgentCertificateSelectorKnown checks that an operator's serial and fingerprint
// identify the same recorded certificate for this tenant and agent.
func (s *Store) AgentCertificateSelectorKnown(ctx context.Context, tenantID, agentID, serial, fingerprint string) (bool, error) {
	serial = normalizeAgentCertSelector(AgentCertSelectorSerial, serial)
	fingerprint = normalizeAgentCertSelector(AgentCertSelectorFingerprint, fingerprint)
	if serial == "" && fingerprint == "" {
		return false, nil
	}
	var known bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM agent_certificate_bindings
			 WHERE tenant_id=$1 AND agent_id=$2
			   AND ($3='' OR serial=$3)
			   AND ($4='' OR fingerprint=$4))`,
			tenantID, agentID, serial, fingerprint).Scan(&known)
	})
	return known, err
}

func (s *Store) ApplyAgentCertificateBindingTx(ctx context.Context, tx pgx.Tx, binding AgentCertificateBinding) error {
	if binding.TenantID == "" || binding.AgentID == "" || binding.Serial == "" || binding.Fingerprint == "" || binding.NotAfter.IsZero() || binding.EventSeq == 0 {
		return errors.New("store: incomplete agent certificate binding event")
	}
	_, err := tx.Exec(ctx, `INSERT INTO agent_certificate_bindings
        (tenant_id, agent_id, serial, fingerprint, not_after, event_seq, parent_serial)
        VALUES ($1,$2,$3,$4,$5,$6,$7)
        ON CONFLICT (tenant_id, agent_id, serial) DO NOTHING`,
		binding.TenantID, binding.AgentID, strings.ToLower(binding.Serial), strings.ToLower(binding.Fingerprint), binding.NotAfter, binding.EventSeq, strings.ToLower(binding.ParentSerial))
	return err
}
