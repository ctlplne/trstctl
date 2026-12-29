// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
)

// Some renewals fail only because the host runs an old agent: the present one
// finishes them. Retrying then changes nothing, so the cause names the host and
// says to replace its agent. The judgment uses the release that the agent
// reports now, so it ends by itself once the agent is replaced.

// lastAgentReleaseWithoutRecovery is the newest agent release that cannot clear
// the key of an interrupted renewal, prove a held key, or check an ML-DSA
// listener by itself.
var lastAgentReleaseWithoutRecovery = [3]int{0, 7, 5}

const agentReplacementGuide = "https://docs.trstctl.com/runbooks/upgrade-standalone/#replace-the-host-agents"

// OldHostAgent is the host agent whose age is why a renewal did not finish.
type OldHostAgent struct {
	Name    string
	Release string
}

// agentLacksRecovery reports whether release, as an agent reports it, is one of
// the old ones. A build without a release number is not judged.
func agentLacksRecovery(release string) bool {
	number, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(release), "v"), "-")
	parts := strings.Split(number, ".")
	if len(parts) != 3 {
		return false
	}
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil {
			return false
		}
		if n != lastAgentReleaseWithoutRecovery[i] {
			return n < lastAgentReleaseWithoutRecovery[i]
		}
	}
	return true
}

// oldHostAgentTx names the agent that last claimed jobID when what it reported
// is something only an old agent fails at. A nil result means the failure has
// another cause, or the agent is current.
func oldHostAgentTx(ctx context.Context, tx pgx.Tx, tenantID string, jobID int64, phrase string) (*OldHostAgent, error) {
	switch phrase {
	case transport.HostRenewSlotBusyDetail, transport.RenewRefusedNoPQCProbe:
	default:
		// An old agent answers a demand to prove the held key with no proof, so
		// the control plane refuses to sign and the report says only that.
		var proofDemanded bool
		if err := tx.QueryRow(ctx, `SELECT convert_from(payload, 'UTF8')::jsonb -> 'held_key' IS NOT NULL
			FROM outbox WHERE tenant_id = $1 AND id = $2 AND destination = 'endpoint.renew'`,
			tenantID, jobID).Scan(&proofDemanded); err != nil || !proofDemanded {
			if errors.Is(err, pgx.ErrNoRows) {
				err = nil
			}
			return nil, err
		}
	}
	var agent OldHostAgent
	err := tx.QueryRow(ctx, `SELECT a.name, a.version
		FROM agent_job_attempt_bindings b
		JOIN agents a ON a.tenant_id = b.tenant_id AND a.id = b.agent_id
		WHERE b.tenant_id = $1 AND b.job_id = $2
		ORDER BY b.attempt DESC LIMIT 1`, tenantID, jobID).Scan(&agent.Name, &agent.Release)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !agentLacksRecovery(agent.Release) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &agent, nil
}

// cause is the sentence for the identity, the notices and the console.
func (a OldHostAgent) cause() string {
	return fmt.Sprintf("The host agent %q runs release %s, which cannot finish this renewal, so retrying does not help. "+
		"Replace the agent on that host before the certificate in service ends, then retry the renewal. How: %s",
		a.Name, a.Release, agentReplacementGuide)
}

// AgentToReplace is a site whose renewal only a new host agent can finish.
type AgentToReplace struct {
	IdentityID string
	Name       string
	Agent      OldHostAgent
	// EndsAt is the end of the certificate that the site serves.
	EndsAt time.Time
}

// agentReplacementScan bounds how many failing renewals are examined, the ones
// whose certificate ends first.
const agentReplacementScan = 100

// RenewalsNeedingNewAgent lists the failing renewals that wait for an old host
// agent to be replaced, the certificate that ends first before the others.
func (s *Store) RenewalsNeedingNewAgent(ctx context.Context, tenantID string) ([]AgentToReplace, error) {
	failing, err := s.ListFailingRenewals(ctx, tenantID, nil, agentReplacementScan)
	if err != nil {
		return nil, err
	}
	var out []AgentToReplace
	for _, renewal := range failing {
		failure, found, err := s.LatestHostRenewalFailure(ctx, tenantID, renewal.IdentityID)
		if err != nil {
			return nil, err
		}
		if found && failure.ReplaceAgent != nil {
			out = append(out, AgentToReplace{IdentityID: renewal.IdentityID, Name: renewal.Name, Agent: *failure.ReplaceAgent, EndsAt: renewal.NotAfter.UTC()})
		}
	}
	return out, nil
}

// OldAgentsCutOff is when the hosts with an old agent lose the control plane: an agent up
// to 0.7.5 does not learn a renewed agent CA, and trusts the certificate that it was
// enrolled with until that one ends.
type OldAgentsCutOff struct {
	Count int
	Names []string // the first few, by name
	At    time.Time
}

const (
	// agentCASigner is the signer's name for the key of the agent CA.
	agentCASigner = "agent-ca"
	// oldAgentsNamed bounds how many agents are named; Count holds them all.
	oldAgentsNamed = 5
)

// OldAgentsCutOff counts the agents that were enrolled before the agent CA was renewed and
// still run a release that does not learn it. Count is zero when there are none.
func (s *Store) OldAgentsCutOff(ctx context.Context, tenantID string) (OldAgentsCutOff, error) {
	var out OldAgentsCutOff
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `WITH trusted AS (
				SELECT not_after FROM public.own_ca_certificates WHERE signer_handle = $2 ORDER BY not_after LIMIT 1
			), renewed AS (
				SELECT min(recorded_at) AS at FROM public.own_ca_certificates
				 WHERE signer_handle = $2 AND not_after > (SELECT not_after FROM trusted)
			)
			SELECT a.version, count(*), (array_agg(a.name ORDER BY a.name))[1:$3], (SELECT not_after FROM trusted)
			  FROM agents a
			 WHERE a.tenant_id = $1 AND a.status <> 'offboarded' AND a.created_at < (SELECT at FROM renewed)
			 GROUP BY a.version`, tenantID, agentCASigner, oldAgentsNamed)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var release string
			var count int
			var names []string
			var at time.Time
			if err := rows.Scan(&release, &count, &names, &at); err != nil {
				return err
			}
			if agentLacksRecovery(release) {
				out.Count, out.At = out.Count+count, at.UTC()
				out.Names = append(out.Names, names...)
			}
		}
		return rows.Err()
	})
	slices.Sort(out.Names)
	out.Names = out.Names[:min(len(out.Names), oldAgentsNamed)]
	return out, err
}
