// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// BrokerAgentKeyLimit bounds an agent's published key set: an agent holds a few
// overlapping short-lived identities, never hundreds.
const BrokerAgentKeyLimit = 20

// BrokerAgentKey is one valid broker-issued certificate of an agent: the public
// material an authorization server checks the agent's signed assertions with.
type BrokerAgentKey struct {
	CertificateID  string
	CertificateDER []byte
	NotAfter       time.Time
}

// ListValidBrokerAgentKeys returns the certificates of the workload the agent ID
// belongs to that are valid at now: inside their validity window and neither
// revoked nor superseded, newest first. A revoked certificate leaves the list as
// soon as its revocation is projected. An ID whose history names two workloads,
// or that was withdrawn, publishes nothing. ownerID is the owner the broker
// derives for the ID.
func (s *Store) ListValidBrokerAgentKeys(ctx context.Context, tenantID, agentID, ownerID string, now time.Time) ([]BrokerAgentKey, error) {
	keys := []BrokerAgentKey{}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		agent, found, err := brokerAgentTx(ctx, tx, tenantID, agentID)
		if err != nil {
			return err
		}
		if !found {
			history, err := brokerAgentHistoryTx(ctx, tx, tenantID, agentID, ownerID)
			if err != nil || history.Undecided || !history.Found() {
				return err
			}
			agent = BrokerAgent{AgentID: history.AgentID, State: BrokerAgentActive, Method: history.Method, Subject: history.Subject}
		}
		if agent.State != BrokerAgentActive {
			return nil
		}
		// The workload is compared here, not in SQL, so that the key set and the
		// issuance decide with one function. The scan is bounded to the newest.
		rows, err := tx.Query(ctx, `SELECT id::text, certificate_der, not_after, broker_issuance FROM certificates
			WHERE tenant_id = $1 AND issuance_idempotency_key LIKE 'broker-issue:%'
			  AND broker_issuance->>'agent_id' = $2 AND certificate_der IS NOT NULL
			  AND (`+brokerCertificateStateSQL("$3")+`) = 'valid'
			ORDER BY not_after DESC, id DESC LIMIT $4`, tenantID, agentID, now, 10*BrokerAgentKeyLimit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var key BrokerAgentKey
			var issuance *BrokerIssuance
			if err := rows.Scan(&key.CertificateID, &key.CertificateDER, &key.NotAfter, &issuance); err != nil {
				return err
			}
			if agent.OwnsIssuance(issuance) && len(keys) < BrokerAgentKeyLimit {
				keys = append(keys, key)
			}
		}
		return rows.Err()
	})
	return keys, err
}
