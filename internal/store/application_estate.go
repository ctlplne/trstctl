// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// Reject an oversized snapshot instead of silently comparing the first page.
const (
	MaxApplicationIdentities = 250
	MaxApplicationListeners  = 1500
)

var ErrApplicationTooLarge = errors.New("application exceeds the identity or listener limit")

// ApplicationIdentityFacts stays inside the process. API callers receive
// only a projection of its public certificate and delivery facts.
type ApplicationIdentityFacts struct {
	ID, Name, Status                         string
	OwnerID, OwnerName, Environment, Service string
	Bound, Revision                          string
	Enabled                                  bool
	Current, Previous                        Certificate
	// ExpiryAncestors runs from the parent of Previous to the original warning.
	// Only the expiry workflow loads this bounded, single-identity path.
	ExpiryAncestors []ExpiryAncestor
	Delivery        InventoryEvidence
	Review          ApplicationBackendReview
	Members         []ApplicationBackend
	Readings        []EndpointVerification
	Pilot           *PQCPilot
	PilotRollback   bool
}

// ApplicationEstate reads the complete observed application from one
// tenant snapshot. An expected inventory must never filter this query:
// doing so would hide new or moved identities from the comparison.
func (s *Store) ApplicationEstate(ctx context.Context, tenantID, application, selected string) ([]ApplicationIdentityFacts, CatalogHistory, error) {
	return s.ApplicationEstateWithPilots(ctx, tenantID, application, selected, nil)
}

type ApplicationPilotRef struct {
	ID       string
	Rollback bool
}

// ApplicationEstateWithPilots reads the review, listeners, certificate and
// requested pilots in one repeatable-read transaction. A missing pilot does
// not remove the corresponding identity from the snapshot.
func (s *Store) ApplicationEstateWithPilots(ctx context.Context, tenantID, application, selected string, selectPilots func(CatalogHistory) (map[string]ApplicationPilotRef, error)) ([]ApplicationIdentityFacts, CatalogHistory, error) {
	var history CatalogHistory
	var facts []ApplicationIdentityFacts
	err := s.withTenantTxOptions(ctx, tenantID, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		history, err = readCatalogHistory(ctx, tx, tenantID, application, selected)
		if err != nil {
			return err
		}
		var pilots map[string]ApplicationPilotRef
		if selectPilots != nil {
			pilots, err = selectPilots(history)
			if err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, `SELECT i.id::text,i.name,i.status,o.id::text,o.name,
 coalesce(o.environment,''),coalesce(o.service,''),coalesce(i.attributes->>'deployment_target_id',''),
 coalesce(d.revision_id,''),coalesce(d.enabled,false)
 FROM identities i
 JOIN owners o ON o.tenant_id=i.tenant_id AND o.id=i.owner_id
 LEFT JOIN deployment_targets d ON d.tenant_id=i.tenant_id AND d.id::text=i.attributes->>'deployment_target_id'
 WHERE i.tenant_id=$1 AND o.application_id=$2 AND i.kind IN ('x509_certificate','x509')
 ORDER BY o.service,o.environment,i.name,i.id LIMIT $3`, tenantID, application, MaxApplicationIdentities+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		var ids []string
		for rows.Next() {
			var f ApplicationIdentityFacts
			if err := rows.Scan(&f.ID, &f.Name, &f.Status, &f.OwnerID, &f.OwnerName, &f.Environment, &f.Service, &f.Bound, &f.Revision, &f.Enabled); err != nil {
				return err
			}
			facts = append(facts, f)
			ids = append(ids, f.ID)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(ids) > MaxApplicationIdentities {
			return ErrApplicationTooLarge
		}
		if len(ids) == 0 {
			return nil
		}
		deliveries, err := identityInventoryEvidenceTx(ctx, tx, tenantID, ids)
		if err != nil {
			return err
		}
		// One endpoint lookup for the entire estate. A shared primary may have
		// several bindings, but a supplemental observation names one identity.
		var scope []string
		type binding struct {
			index  int
			target string
		}
		byEndpoint := make(map[string][]binding)
		pilotTargets := 0
		for i := range facts {
			f := &facts[i]
			f.Delivery = deliveries[f.ID]
			if plan, ok := pilots[f.ID]; ok {
				pilot, err := s.GetPQCPilotTx(ctx, tx, tenantID, plan.ID)
				if err != nil && !errors.Is(err, pgx.ErrNoRows) {
					return err
				}
				if err == nil {
					for _, w := range pilot.Waves {
						pilotTargets += len(w.Targets)
						if pilotTargets > MaxApplicationListeners {
							return ErrApplicationTooLarge
						}
					}
					f.Pilot = &pilot
					f.PilotRollback = plan.Rollback
				}
			}
			if err := readApplicationIdentityTx(ctx, tx, tenantID, f); err != nil {
				return err
			}
			if len(scope)+2*len(f.Members) > 2*MaxApplicationListeners {
				return ErrApplicationTooLarge
			}
			for _, m := range f.Members {
				for _, ep := range []string{m.TargetID, applicationReadingPrefix + f.ID + "/" + m.TargetID} {
					scope = append(scope, ep)
					byEndpoint[ep] = append(byEndpoint[ep], binding{i, m.TargetID})
				}
			}
		}
		if len(scope) == 0 {
			return nil
		}
		readings, err := listEndpointVerificationsTx(ctx, tx, tenantID, scope)
		if err != nil {
			return err
		}
		for _, v := range readings {
			for _, b := range byEndpoint[v.EndpointID] {
				r := v
				r.EndpointID = b.target
				facts[b.index].Readings = append(facts[b.index].Readings, r)
			}
		}
		return nil
	})
	if err != nil {
		return nil, CatalogHistory{}, err
	}
	return facts, history, nil
}

func readApplicationIdentityTx(ctx context.Context, tx pgx.Tx, tenantID string, f *ApplicationIdentityFacts) error {
	var err error
	f.Review, f.Members, err = applicationBackendsTx(ctx, tx, tenantID, f.ID)
	if err != nil {
		return err
	}
	err = activeIdentityCertificateTx(ctx, tx, tenantID, f.ID, &f.Current)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil || f.Current.ReplacesID == nil {
		return err
	}
	err = scanCertificate(tx.QueryRow(ctx, `SELECT `+certificateColumns+` FROM certificates WHERE tenant_id=$1 AND id=$2`, tenantID, *f.Current.ReplacesID), &f.Previous)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	return err
}
