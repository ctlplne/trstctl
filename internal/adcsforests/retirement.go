// SPDX-License-Identifier: BUSL-1.1

package adcsforests

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
)

// Remaining is a certificate that still depends on an old authority.
type Remaining struct {
	Serial     string    `json:"serial"`
	CommonName string    `json:"common_name"`
	Requester  string    `json:"enrolled_by"`
	NotAfter   time.Time `json:"not_after"`
	Places     []string  `json:"places"`
	// Accepted is the reason somebody gave for leaving it at the old authority.
	Accepted   string `json:"accepted_reason,omitempty"`
	AcceptedBy string `json:"accepted_by,omitempty"`
}

// AuthorityRetirement is one old authority of a program.
type AuthorityRetirement struct {
	ForestID  string      `json:"forest_id"`
	Forest    string      `json:"forest"`
	Authority string      `json:"ca_config"`
	Reach     Reach       `json:"reach"`
	Criteria  []Criterion `json:"criteria"`
	Ready     bool        `json:"ready"`
	// Remaining lists what was not moved.
	Remaining []Remaining `json:"remaining"`
	RetiredAt *time.Time  `json:"retired_at,omitempty"`
	RetiredBy string      `json:"retired_by,omitempty"`
	// The wire name predates snapshot comparison. This counts unexpired
	// certificates absent at retirement and present in the latest complete
	// read. The CA's processing time is not available in this inventory.
	IssuedSince int `json:"issued_since_retirement"`
	maximumOnly bool
}

// Retirement is every old authority of a program.
type Retirement struct {
	Authorities []AuthorityRetirement `json:"authorities"`
}

type exception struct{ reason, by string }

const inventoryBaseline = "inventory_baseline"

type retired struct {
	at            time.Time
	by            string
	lastRequestID int
	baseline      []int64
	criteria      []Criterion
}

func (s *Service) decisions(ctx context.Context, tenantID, programID string) (map[string]exception, map[string]retired, error) {
	exceptions, retirements := map[string]exception{}, map[string]retired{}
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT forest_id::text, ca_config, serial, reason, accepted_by FROM adcs_exceptions
			WHERE tenant_id = $1 AND program_id = $2`, tenantID, programID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var forest, config, serial string
			var x exception
			if err := rows.Scan(&forest, &config, &serial, &x.reason, &x.by); err != nil {
				return err
			}
			exceptions[forest+"\x00"+config+"\x00"+serial] = x
		}
		if err := rows.Err(); err != nil {
			return err
		}
		done, err := tx.Query(ctx, `SELECT forest_id::text, ca_config, retired_at, retired_by, last_request_id, baseline_request_ids, criteria FROM adcs_retirements
			WHERE tenant_id = $1 AND program_id = $2`, tenantID, programID)
		if err != nil {
			return err
		}
		defer done.Close()
		for done.Next() {
			var forest, config string
			var r retired
			var criteria []byte
			if err := done.Scan(&forest, &config, &r.at, &r.by, &r.lastRequestID, &r.baseline, &criteria); err != nil {
				return err
			}
			if err := json.Unmarshal(criteria, &r.criteria); err != nil {
				return err
			}
			retirements[forest+"\x00"+config] = r
		}
		return done.Err()
	})
	return exceptions, retirements, err
}

// The pending list is keyed by tenant and HOST\CA-Name. A second forest
// may use that same name. Only its companion summary from the same event
// identifies the reporting relay. A later count-only sweep invalidates it.
func pendingForForest(ctx context.Context, tx pgx.Tx, tenantID string, f Forest, config string, now time.Time) (int, bool, error) {
	var pending int
	err := tx.QueryRow(ctx, `SELECT d.pending FROM adcs_ca_pending_requests p
        JOIN adcs_ca_databases d ON d.tenant_id=$1 AND d.ca_config=p.ca_config
          AND d.event_sequence=p.event_sequence AND d.ingested_at=p.observed_at
        WHERE p.tenant_id=$1 AND p.ca_config=$2 AND d.source=$3
          AND NOT p.truncated AND d.pending=jsonb_array_length(p.requests)
          AND d.last_error='' AND d.rows_rejected=0 AND d.unknown=0 AND d.unparsed=0
          AND p.observed_at BETWEEN $4 AND $5 AND p.observed_at >= $6
          AND NOT EXISTS (
              SELECT 1 FROM adcs_forests other CROSS JOIN LATERAL unnest(other.ca_configs) ca
              WHERE other.tenant_id=$1 AND other.forest_id<>$7 AND other.relay_agent_id=$8
                AND (other.removed_at IS NULL OR other.removed_at>=p.observed_at)
                AND lower(ca)=lower($2)
          ) FOR SHARE OF d,p`, tenantID, config, "relay:"+f.RelayID, now.Add(-readFresh), now, f.CreatedAt, f.ID, f.RelayID).Scan(&pending)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	return pending, err == nil, err
}

// authority judges one group's authority against every criterion, from what is
// known now.
func (s *Service) authority(ctx context.Context, moves Moves, tenantID string, state groupState, exceptions map[string]exception) (AuthorityRetirement, int, error) {
	g := state.view.Group
	out := AuthorityRetirement{ForestID: g.ForestID, Forest: state.view.Forest, Authority: g.CAConfig, Reach: state.view.Reach, Remaining: []Remaining{}}
	forest, err := s.Forest(ctx, tenantID, g.ForestID)
	if err != nil {
		return out, 0, err
	}
	name := caName(g.CAConfig)
	add := func(criterion, met, unmet, step string, ok bool) {
		c := Criterion{Name: criterion, Met: ok, Detail: met}
		if !ok {
			c.Detail, c.Step = unmet, step
		}
		out.Criteria = append(out.Criteria, c)
	}

	add("forest_known", "The forest was read and its relay is connected.", strings.TrimSpace("The forest is unknown. "+state.view.Reach.Why),
		"Restore the relay or the CA in "+forest.DNSName+", then choose Read now on the forest.", state.view.Reach.Known)

	moved := map[SiteRef]bool{}
	unsettled := 0
	for _, move := range state.record.Moves {
		if move.RolledBack {
			continue
		}
		status, started, err := moves.IssuerMoveStatus(ctx, tenantID, move.ID)
		if err != nil {
			return out, 0, err
		}
		if !started {
			unsettled++
			continue
		}
		fingerprints := map[string]string{}
		for _, site := range move.Sites {
			fingerprints[site.Key] = strings.ToLower(site.Fingerprint)
		}
		for _, site := range status.Sites {
			fp := fingerprints[site.Key]
			if site.State == "served" && site.Key != "" && fp != "" {
				moved[SiteRef{Key: site.Key, Fingerprint: fp}] = true
			} else {
				unsettled++
			}
			delete(fingerprints, site.Key)
		}
		unsettled += len(fingerprints) // no status is not proof of service
	}
	waiting, unplaced, lastID := 0, 0, 0
	for _, c := range state.certificates {
		lastID = max(lastID, c.RequestID)
		places := []string{}
		installed := c.placed()
		for _, site := range installed {
			if site.Kind == siteMoved && moved[SiteRef{Key: site.Key, Fingerprint: strings.ToLower(c.Fingerprint)}] {
				continue
			}
			places = append(places, site.Name+" at "+site.Place)
		}
		if len(installed) != 0 && len(places) == 0 {
			continue
		}
		item := Remaining{Serial: c.Serial, CommonName: c.CommonName, Requester: c.Requester, NotAfter: c.NotAfter, Places: places}
		if x, ok := exceptions[g.ForestID+"\x00"+g.CAConfig+"\x00"+c.Serial]; ok {
			item.Accepted, item.AcceptedBy = x.reason, x.by
		} else if len(places) > 0 {
			waiting++
		} else {
			unplaced++
		}
		out.Remaining = append(out.Remaining, item)
	}
	add("sites_moved", "Every certificate found at a site serves the new authority's certificate or was accepted as left behind.",
		plural(waiting, "certificate is", "certificates are")+" still installed from "+name+", and "+plural(unsettled, "site of a move is", "sites of a move are")+" not yet checked.",
		"Start the group's wave, or fix the failed sites and choose Continue. Accept what will be left behind, with a reason.",
		waiting == 0 && unsettled == 0)
	add("unplaced_settled", "No certificate is left whose place nobody knows.",
		plural(unplaced, "certificate was", "certificates were")+" not found at any site.",
		"Scan the hosts of "+forest.DNSName+" with an agent so that they are found, revoke them at "+name+", or accept each one with a reason.",
		unplaced == 0)

	var seen publications
	var pending int
	var valid bool
	err = s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		now := s.now()
		seen, err = publicationsFor(ctx, tx, tenantID, forest, now)
		if err != nil {
			return err
		}
		pending, valid, err = pendingForForest(ctx, tx, tenantID, forest, g.CAConfig, now)
		return err
	})
	if err != nil {
		return out, 0, err
	}
	published, observed := seen.published(g.CAConfig, forest.DNSName)
	templates := strings.Join(published, ", ")
	unmet := name + " still publishes: " + templates + "."
	step := "On the server of " + name + ", open certsrv.msc, choose Certificate Templates and delete each of: " + templates +
		". This removes them from the CA only. Then run the forest's AD CS discovery source again."
	if !observed {
		unmet = "Discovery has no current, complete publication list for " + g.CAConfig + "."
		step = "Check the CA host, relay and directory read access. Run the forest's AD CS discovery source again."
	}
	add("no_templates_published", name+" publishes no certificate template.", unmet, step, observed && len(published) == 0)

	unmet = plural(pending, "request waits", "requests wait") + " for a decision at " + name + "."
	step = "Approve or deny each pending request on the Posture page, or in certsrv.msc under Pending Requests, then read the CA database again."
	if !valid {
		unmet = "There is no current, complete list of pending requests that identifies " + name + " in this forest."
		step = "Check that the CA configuration identifies one authority on this relay. On the Posture page, read the CA database of " + g.CAConfig + " with the relay of " + forest.Name + " and resolve any rejected rows."
	}
	add("no_pending_requests", "No request waits at "+name+".", unmet, step, valid && pending == 0)

	out.Ready = !slices.ContainsFunc(out.Criteria, func(c Criterion) bool { return !c.Met })
	return out, lastID, nil
}

func (s *Service) retirement(ctx context.Context, moves Moves, tenantID string, p Program) (Retirement, []int, error) {
	states, err := s.states(ctx, moves, tenantID, p)
	if err != nil {
		return Retirement{}, nil, err
	}
	return s.retirementForStates(ctx, moves, tenantID, p, states)
}

// Use the same read for the signed certificate table and its counts.
func (s *Service) retirementForStates(ctx context.Context, moves Moves, tenantID string, p Program, states []groupState) (Retirement, []int, error) {
	exceptions, retirements, err := s.decisions(ctx, tenantID, p.ID)
	if err != nil {
		return Retirement{}, nil, err
	}
	out, last := Retirement{Authorities: []AuthorityRetirement{}}, []int{}
	for _, state := range states {
		a, lastID, err := s.authority(ctx, moves, tenantID, state, exceptions)
		if err != nil {
			return out, nil, err
		}
		if r, ok := retirements[a.ForestID+"\x00"+a.Authority]; ok {
			at := r.at
			a.RetiredAt, a.RetiredBy, a.Criteria, a.Ready = &at, r.by, r.criteria, false
			a.maximumOnly = r.baseline == nil
			for _, c := range state.certificates {
				// Request IDs identify requests within one CA, not their
				// completion order. A pending request can finish below the
				// maximum. Preserve the old lower bound for legacy records.
				seen := c.RequestID <= r.lastRequestID
				if !a.maximumOnly {
					_, seen = slices.BinarySearch(r.baseline, int64(c.RequestID))
				}
				if !seen {
					a.IssuedSince++
				}
			}
		}
		out.Authorities = append(out.Authorities, a)
		last = append(last, lastID)
	}
	return out, last, nil
}

// Retirement says for each old authority of a program what still depends on it.
func (s *Service) Retirement(ctx context.Context, moves Moves, tenantID, programID string) (Retirement, error) {
	p, err := s.program(ctx, tenantID, programID)
	if err != nil {
		return Retirement{}, err
	}
	out, _, err := s.retirement(ctx, moves, tenantID, p)
	return out, err
}

// ExceptionRequest accepts a certificate that stays at the old authority.
type ExceptionRequest struct {
	ForestID  string `json:"forest_id"`
	Authority string `json:"ca_config"`
	Serial    string `json:"serial"`
	Reason    string `json:"reason"`
}

// Accept records that a certificate is left at the old authority. Only the
// approver of the authority's group may, and one who made the program or set how
// the group is moved only where one person is allowed to do both.
func (s *Service) Accept(ctx context.Context, moves Moves, tenantID, programID, subject, command string, req ExceptionRequest) error {
	p, err := s.program(ctx, tenantID, programID)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(p.Plan.Groups, func(g Group) bool { return g.ForestID == req.ForestID && g.CAConfig == req.Authority })
	if i < 0 {
		return ErrNotFound
	}
	g := p.Plan.Groups[i]
	if subject != g.Approver {
		return forbid("Only " + g.Approver + ", the named approver of this group, can accept what it leaves behind.")
	}
	if wrote(p, g, subject) {
		var alone bool
		if err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			var err error
			alone, err = s.Store.SingleOperatorStandingTx(ctx, tx, tenantID, subject, authz.ApprovalCertificates)
			return err
		}); err != nil {
			return err
		}
		if !alone {
			return forbid("You made this plan, so another person accepts what it leaves behind.")
		}
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if req.Reason == "" || len(req.Reason) > 500 {
		return invalid("Give a reason of at most 500 characters.")
	}
	certs, err := s.ledger(ctx, tenantID, req.ForestID, req.Authority)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(certs, func(c ledgerRow) bool { return c.Serial == req.Serial }) {
		return refuse("This authority has no unexpired certificate with that serial number.")
	}
	return record(ctx, s.Store, s.Log, tenantID, command, EventExceptionAccepted, ExceptionAccepted{ProgramID: programID,
		ForestID: req.ForestID, CAConfig: req.Authority, Serial: req.Serial, Reason: req.Reason}, nil)
}

// RetireRequest names an old authority.
type RetireRequest struct {
	ForestID  string `json:"forest_id"`
	Authority string `json:"ca_config"`
}

// Retire records the decision and the read that supports future comparisons.
// It changes nothing in the directory.
func (s *Service) Retire(ctx context.Context, moves Moves, tenantID, programID string, req RetireRequest) error {
	p, err := s.program(ctx, tenantID, programID)
	if err != nil {
		return err
	}
	status, last, err := s.retirement(ctx, moves, tenantID, p)
	if err != nil {
		return err
	}
	for i, a := range status.Authorities {
		if a.ForestID != req.ForestID || a.Authority != req.Authority {
			continue
		}
		if a.RetiredAt != nil {
			return nil
		}
		if !a.Ready {
			unmet := []string{}
			for _, c := range a.Criteria {
				if !c.Met {
					unmet = append(unmet, c.Detail)
				}
			}
			return refuse(caName(a.Authority) + " cannot be retired yet. " + strings.Join(unmet, " "))
		}
		// checkRetirement verifies the complete read is unchanged before
		// the event and its projection can record this criterion.
		a.Criteria = append(a.Criteria, Criterion{Name: inventoryBaseline, Met: true,
			Detail: "The complete forest read supplies the request IDs for comparison with later reads. Check issuance times at the CA."})
		check := s.checkRetirement(ctx, tenantID, a)
		return recordChecked(ctx, s.Store, s.Log, tenantID, programID+":"+a.ForestID+":"+a.Authority, EventAuthorityRetired,
			AuthorityRetired{ProgramID: programID, ForestID: a.ForestID, CAConfig: a.Authority, LastRequestID: last[i], Criteria: a.Criteria}, check, nil)
	}
	return ErrNotFound
}

// Keep a newly arrived template or pending list, or an interrupted refresh,
// from invalidating the decision between preview and event publication.
func (s *Service) checkRetirement(ctx context.Context, tenantID string, a AuthorityRetirement) func(context.Context, pgx.Tx) error {
	return checkForest(tenantID, a.ForestID, func(tx pgx.Tx, current Forest) error {
		if err := checkSource(ctx, tx, tenantID, current, nil); err != nil {
			return err
		}
		// Serialize this final read with the source snapshot replacement
		// in ApplyADCSPostureObservedForSourceTx, including insertions.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))`, "adcs-posture\x1f"+tenantID); err != nil {
			return err
		}
		now := s.now()
		if current.OKAt == nil || a.Reach.AsOf == nil || !current.OKAt.Equal(*a.Reach.AsOf) || current.ReadID != "" ||
			current.readPage != 0 || current.LastError != "" || current.Rejected != 0 || current.OKAt.After(now) || now.Sub(*current.OKAt) > readFresh {
			return refuse("The forest read changed. Check retirement again.")
		}
		seen, err := publicationsFor(ctx, tx, tenantID, current, now)
		if err != nil {
			return err
		}
		if names, ok := seen.published(a.Authority, current.DNSName); !ok || len(names) > 0 {
			return refuse("The published template list changed. Check retirement again.")
		}
		count, valid, err := pendingForForest(ctx, tx, tenantID, current, a.Authority, now)
		if err != nil {
			return err
		}
		if !valid || count != 0 {
			return refuse("The pending request list changed. Check retirement again.")
		}
		return nil
	})
}
