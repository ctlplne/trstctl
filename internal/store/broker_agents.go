// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/subjectmatch"
)

// An agent ID belongs to one workload. BrokerAgent is that binding: the
// attestation method and subject that proved itself for the ID, or that a person
// registered for it.
const (
	BrokerAgentActive    = "active"
	BrokerAgentReleased  = "released"
	BrokerAgentWithdrawn = "withdrawn"

	// How a binding came to be.
	BrokerAgentFromFirstUse     = "first_use"
	BrokerAgentFromHistory      = "history"
	BrokerAgentFromRegistration = "registration"
	// BrokerAgentSourceSettled marks an event that only names the trust source of a
	// binding made before sources were kept.
	BrokerAgentSourceSettled = "trust_source"
)

// BrokerAgent is one row of broker_agents.
type BrokerAgent struct {
	AgentID        string
	State          string
	Registered     bool
	Method         string
	Subject        string
	SubjectPattern bool
	Issuer         string
	// TrustSource is the ID of the trust source that verified the workload. It is empty
	// until the next proof for a binding that was made before sources were kept.
	TrustSource   string
	Scopes        []string
	MaxTTLSeconds int64
	Requesters    []string
	Principals    []string
	BoundSource   string
	UpdatedBy     string
	Reason        string
	UpdatedAt     time.Time
	Revision      int64
}

// BrokerAgentFold is the form of an agent ID that two spellings of it share.
func BrokerAgentFold(agentID string) string { return strings.ToLower(strings.TrimSpace(agentID)) }

// BrokerAgentFence names the lock that orders every decision about one agent ID
// across replicas: who it belongs to, what is signed for it, and its withdrawal.
func BrokerAgentFence(agentID string) string {
	return "agent:" + crypto.SHA256Hex([]byte(BrokerAgentFold(agentID)))[:40]
}

// Admits reports whether a freshly verified workload is the one the ID belongs to.
func (a BrokerAgent) Admits(method, subject, issuer, trustSource string) bool {
	if a.State != BrokerAgentActive || a.Method == "" || a.Method != method || subject == "" {
		return false
	}
	if a.Issuer != "" && a.Issuer != issuer || a.TrustSource != "" && a.TrustSource != trustSource {
		return false
	}
	if a.SubjectPattern {
		return subjectmatch.Match(a.Subject, subject)
	}
	return a.Subject == subject
}

// OwnsIssuance reports whether a recorded certificate was issued to the workload
// the ID belongs to. A certificate recorded before issuers were kept names none.
func (a BrokerAgent) OwnsIssuance(m *BrokerIssuance) bool {
	if m == nil {
		return false
	}
	issuer := m.Issuer
	if issuer == "" {
		issuer = a.Issuer
	}
	source := m.TrustSource
	if source == "" {
		source = a.TrustSource
	}
	return a.Admits(m.Method, m.Subject, issuer, source)
}

const brokerAgentColumns = `agent_id, state, registered, method, subject, subject_pattern, issuer, scopes,
	max_ttl_seconds, requesters, principals, bound_source, updated_by, reason, updated_at, revision, trust_source`

func scanBrokerAgent(row pgx.Row) (BrokerAgent, error) {
	var a BrokerAgent
	err := row.Scan(&a.AgentID, &a.State, &a.Registered, &a.Method, &a.Subject, &a.SubjectPattern, &a.Issuer, &a.Scopes,
		&a.MaxTTLSeconds, &a.Requesters, &a.Principals, &a.BoundSource, &a.UpdatedBy, &a.Reason, &a.UpdatedAt, &a.Revision, &a.TrustSource)
	return a, err
}

func brokerAgentTx(ctx context.Context, tx pgx.Tx, tenantID, agentID string) (BrokerAgent, bool, error) {
	a, err := scanBrokerAgent(tx.QueryRow(ctx, `SELECT `+brokerAgentColumns+` FROM broker_agents
		WHERE tenant_id = $1 AND agent_key = $2`, tenantID, BrokerAgentFold(agentID)))
	if errors.Is(err, pgx.ErrNoRows) {
		return BrokerAgent{}, false, nil
	}
	return a, err == nil, err
}

// GetBrokerAgent reads the binding of an agent ID, in any spelling.
func (s *Store) GetBrokerAgent(ctx context.Context, tenantID, agentID string) (agent BrokerAgent, found bool, err error) {
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		agent, found, err = brokerAgentTx(ctx, tx, tenantID, agentID)
		return err
	})
	return agent, found, err
}

// BrokerAgentHistory is what the certificates of an ID without a binding say
// about whose it is: the workload they name, or that a person has to decide.
type BrokerAgentHistory struct {
	// AgentID is the spelling of the newest certificate.
	AgentID, Method, Subject string
	// Undecided is true when the certificates name more than one workload, or
	// none although certificates exist.
	Undecided bool
}

// Found reports whether the ID has certificates at all.
func (h BrokerAgentHistory) Found() bool { return h.Undecided || h.Subject != "" }

func brokerAgentHistoryTx(ctx context.Context, tx pgx.Tx, tenantID, agentID, ownerID string) (BrokerAgentHistory, error) {
	var out BrokerAgentHistory
	// A certificate whose issuance facts were never recorded, or were removed,
	// still belongs to the agent's owner. It names no workload.
	rows, err := tx.Query(ctx, `SELECT coalesce(broker_issuance->>'agent_id', ''), coalesce(broker_issuance->>'method', ''),
			coalesce(broker_issuance->>'subject', '') FROM certificates
		WHERE tenant_id = $1 AND issuance_idempotency_key LIKE 'broker-issue:%'
		  AND (lower(broker_issuance->>'agent_id') = $2 OR (broker_issuance IS NULL AND owner_id = $3::uuid))
		GROUP BY 1, 2, 3
		ORDER BY max(created_at) DESC`, tenantID, BrokerAgentFold(agentID), ownerID)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	unnamed := false
	for rows.Next() {
		var spelling, method, subject string
		if err := rows.Scan(&spelling, &method, &subject); err != nil {
			return out, err
		}
		switch {
		case method == "" || subject == "":
			unnamed = true
		case out.Subject == "":
			out.AgentID, out.Method, out.Subject = spelling, method, subject
		case out.Method != method || out.Subject != subject:
			out.Undecided = true
		}
	}
	if out.Subject == "" && unnamed {
		out.Undecided = true
	}
	return out, rows.Err()
}

// ReadBrokerAgentHistory reads the history of an agent ID. ownerID is the owner
// the broker derives for it.
func (s *Store) ReadBrokerAgentHistory(ctx context.Context, tenantID, agentID, ownerID string) (history BrokerAgentHistory, err error) {
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		history, err = brokerAgentHistoryTx(ctx, tx, tenantID, agentID, ownerID)
		return err
	})
	return history, err
}

// BrokerAgentListLimit bounds one list of agents.
const BrokerAgentListLimit = 200

// ListBrokerAgents returns the bindings in the order of their keys, after the
// given key, and the agent IDs that have certificates and no binding.
func (s *Store) ListBrokerAgents(ctx context.Context, tenantID, after string, limit int) (agents []BrokerAgent, unbound []string, err error) {
	if limit < 1 || limit > BrokerAgentListLimit+1 {
		return nil, nil, errors.New("store: broker agent list limit is out of range")
	}
	agents, unbound = []BrokerAgent{}, []string{}
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+brokerAgentColumns+` FROM broker_agents
			WHERE tenant_id = $1 AND agent_key > $2 ORDER BY agent_key LIMIT $3`, tenantID, after, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			a, err := scanBrokerAgent(rows)
			if err != nil {
				return err
			}
			agents = append(agents, a)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if after != "" {
			return nil
		}
		unboundRows, err := tx.Query(ctx, `SELECT DISTINCT c.broker_issuance->>'agent_id' FROM certificates c
			WHERE c.tenant_id = $1 AND c.issuance_idempotency_key LIKE 'broker-issue:%' AND c.broker_issuance IS NOT NULL
			  AND NOT EXISTS (SELECT 1 FROM broker_agents b WHERE b.tenant_id = $1
			      AND b.agent_key = lower(c.broker_issuance->>'agent_id'))
			ORDER BY 1 LIMIT $2`, tenantID, BrokerAgentListLimit)
		if err != nil {
			return err
		}
		unbound, err = pgx.CollectRows(unboundRows, pgx.RowTo[string])
		return err
	})
	return agents, unbound, err
}

// BrokerAgentCertificate is a certificate of an agent that is neither revoked
// nor past its end.
type BrokerAgentCertificate struct {
	ID       string
	Issuance *BrokerIssuance
}

// ListLiveBrokerAgentCertificates returns a page of an agent's certificates, in
// any spelling of its ID, that could still be used, after the given ID.
func (s *Store) ListLiveBrokerAgentCertificates(ctx context.Context, tenantID, agentID, ownerID, after string, now time.Time, limit int) ([]BrokerAgentCertificate, error) {
	if after == "" {
		after = ZeroUUID
	}
	out := []BrokerAgentCertificate{}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, broker_issuance FROM certificates
			WHERE tenant_id = $1 AND issuance_idempotency_key LIKE 'broker-issue:%'
			  AND (lower(broker_issuance->>'agent_id') = $2 OR (broker_issuance IS NULL AND owner_id = $3::uuid))
			  AND status <> 'revoked' AND (not_after IS NULL OR not_after > $4) AND id > $5::uuid
			ORDER BY id LIMIT $6`, tenantID, BrokerAgentFold(agentID), ownerID, now, after, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c BrokerAgentCertificate
			if err := rows.Scan(&c.ID, &c.Issuance); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// BrokerAgentRequestedBy returns the agents that the given principals asked for
// identities for and that still hold a certificate in time.
func (s *Store) BrokerAgentRequestedBy(ctx context.Context, tenantID string, principals []string, now time.Time) ([]string, error) {
	out := []string{}
	if len(principals) == 0 {
		return out, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT broker_issuance->>'agent_id' FROM certificates
			WHERE tenant_id = $1 AND issuance_idempotency_key LIKE 'broker-issue:%'
			  AND broker_issuance->>'requested_by' = ANY($2) AND status <> 'revoked' AND not_after > $3
			ORDER BY 1 LIMIT $4`, tenantID, principals, now, BrokerAgentListLimit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return out, err
}

// UpsertBrokerAgentTx writes a binding that a person registered, released or
// withdrew. An older event never replaces a newer one.
func (s *Store) UpsertBrokerAgentTx(ctx context.Context, tx pgx.Tx, tenantID string, a BrokerAgent, sequence uint64) error {
	_, err := tx.Exec(ctx, `INSERT INTO broker_agents (tenant_id, agent_key, agent_id, state, registered, method, subject,
			subject_pattern, issuer, scopes, max_ttl_seconds, requesters, principals, bound_source, updated_by, reason,
			updated_at, revision, event_sequence, trust_source)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, 1, $18, $19)
		ON CONFLICT (tenant_id, agent_key) DO UPDATE SET agent_id = EXCLUDED.agent_id, state = EXCLUDED.state,
			registered = EXCLUDED.registered, method = EXCLUDED.method, subject = EXCLUDED.subject,
			subject_pattern = EXCLUDED.subject_pattern, issuer = EXCLUDED.issuer, scopes = EXCLUDED.scopes,
			max_ttl_seconds = EXCLUDED.max_ttl_seconds, requesters = EXCLUDED.requesters, principals = EXCLUDED.principals,
			bound_source = EXCLUDED.bound_source, updated_by = EXCLUDED.updated_by, reason = EXCLUDED.reason,
			updated_at = EXCLUDED.updated_at, revision = broker_agents.revision + 1, event_sequence = EXCLUDED.event_sequence,
			trust_source = EXCLUDED.trust_source
		WHERE broker_agents.event_sequence < EXCLUDED.event_sequence`,
		tenantID, BrokerAgentFold(a.AgentID), a.AgentID, a.State, a.Registered, a.Method, a.Subject, a.SubjectPattern,
		a.Issuer, nonNilStrings(a.Scopes), a.MaxTTLSeconds, nonNilStrings(a.Requesters), nonNilStrings(a.Principals),
		a.BoundSource, a.UpdatedBy, a.Reason, a.UpdatedAt, sequence, a.TrustSource)
	return err
}

// BindBrokerAgentTx writes the binding of a first use or of history. It takes an
// ID that nobody holds. An existing binding stays as it is, except that one made
// from history, which names no issuer, takes the issuer of the workload's next
// proof and holds it.
func (s *Store) BindBrokerAgentTx(ctx context.Context, tx pgx.Tx, tenantID string, a BrokerAgent, sequence uint64) error {
	_, err := tx.Exec(ctx, `INSERT INTO broker_agents (tenant_id, agent_key, agent_id, state, method, subject, issuer,
			bound_source, updated_at, revision, event_sequence, trust_source)
		VALUES ($1, $2, $3, 'active', $4, $5, $6, $7, $8, 1, $9, $10)
		ON CONFLICT (tenant_id, agent_key) DO UPDATE SET agent_id = EXCLUDED.agent_id, state = 'active',
			method = EXCLUDED.method, subject = EXCLUDED.subject, subject_pattern = false, issuer = EXCLUDED.issuer,
			bound_source = EXCLUDED.bound_source, updated_by = '', reason = '', updated_at = EXCLUDED.updated_at,
			revision = broker_agents.revision + 1, event_sequence = EXCLUDED.event_sequence, trust_source = EXCLUDED.trust_source
		WHERE broker_agents.event_sequence < EXCLUDED.event_sequence AND (broker_agents.state = 'released'
			OR (broker_agents.state = 'active' AND broker_agents.bound_source = 'history' AND broker_agents.issuer = ''
				AND EXCLUDED.issuer <> '' AND broker_agents.method = EXCLUDED.method AND broker_agents.subject = EXCLUDED.subject))`,
		tenantID, BrokerAgentFold(a.AgentID), a.AgentID, a.Method, a.Subject, a.Issuer, a.BoundSource, a.UpdatedAt, sequence, a.TrustSource)
	return err
}

// SettleBrokerAgentSourceTx gives a binding that names no trust source the one that
// verified the workload's next proof. It changes nothing else.
func (s *Store) SettleBrokerAgentSourceTx(ctx context.Context, tx pgx.Tx, tenantID, agentID, trustSource string, at time.Time, sequence uint64) error {
	_, err := tx.Exec(ctx, `UPDATE broker_agents SET trust_source = $3, updated_at = $4, revision = revision + 1, event_sequence = $5
		WHERE tenant_id = $1 AND agent_key = $2 AND state = 'active' AND trust_source = '' AND event_sequence < $5`,
		tenantID, BrokerAgentFold(agentID), trustSource, at, sequence)
	return err
}

// WithdrawBrokerAgentTx closes an ID and keeps whose it was, so that a person
// sees it. No identity is issued for it until a person registers or releases it.
func (s *Store) WithdrawBrokerAgentTx(ctx context.Context, tx pgx.Tx, tenantID string, a BrokerAgent, sequence uint64) error {
	_, err := tx.Exec(ctx, `INSERT INTO broker_agents (tenant_id, agent_key, agent_id, state, updated_by, reason, updated_at,
			revision, event_sequence)
		VALUES ($1, $2, $3, 'withdrawn', $4, $5, $6, 1, $7)
		ON CONFLICT (tenant_id, agent_key) DO UPDATE SET state = 'withdrawn', updated_by = EXCLUDED.updated_by,
			reason = EXCLUDED.reason, updated_at = EXCLUDED.updated_at, revision = broker_agents.revision + 1,
			event_sequence = EXCLUDED.event_sequence
		WHERE broker_agents.event_sequence < EXCLUDED.event_sequence`,
		tenantID, BrokerAgentFold(a.AgentID), a.AgentID, a.UpdatedBy, a.Reason, a.UpdatedAt, sequence)
	return err
}

// brokerAgentFenceWait bounds how long one decision about an agent ID waits for
// another one about the same ID.
const brokerAgentFenceWait = 10 * time.Second

// WithBrokerAgent runs fn while no other request, on any replica, decides about
// the same agent ID.
func (s *Store) WithBrokerAgent(ctx context.Context, tenantID, agentID string, fn func(context.Context) error) error {
	deadline := time.Now().Add(brokerAgentFenceWait)
	for {
		entered := false
		err := s.WithTenantResourceCreation(ctx, tenantID, BrokerAgentFence(agentID), func(work context.Context) error {
			entered = true
			return fn(work)
		})
		if entered || !errors.Is(err, ErrResourceAdmissionBusy) || time.Now().After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// BrokerAgentLastIssued is when each agent ID, without letter case, last got an
// identity.
func (s *Store) BrokerAgentLastIssued(ctx context.Context, tenantID string) (map[string]time.Time, error) {
	out := map[string]time.Time{}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT lower(broker_issuance->>'agent_id'), max(created_at) FROM certificates
			WHERE tenant_id = $1 AND issuance_idempotency_key LIKE 'broker-issue:%' AND broker_issuance IS NOT NULL
			GROUP BY 1`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var agent string
			var at time.Time
			if err := rows.Scan(&agent, &at); err != nil {
				return err
			}
			out[agent] = at
		}
		return rows.Err()
	})
	return out, err
}
