// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

var (
	ErrCatalogReviewConflict = errors.New("application catalog changed or source revision already used. Refresh the inventory and compare the new revision")
	ErrCatalogReviewMissing  = errors.New("application catalog review not found")
)

type ApplicationCatalogReview struct {
	ReviewID         string    `json:"review_id"`
	PreviousReviewID string    `json:"previous_review_id,omitempty"`
	ReviewedAt       time.Time `json:"reviewed_at"`
	Reviewer         string    `json:"reviewer"`
	CatalogSHA256    string    `json:"catalog_sha256"`
}

type CatalogHistory struct {
	Active      string
	Selected    ApplicationCatalogReview
	Predecessor *ApplicationCatalogReview
	Catalog     json.RawMessage
	Previous    json.RawMessage
}

// Lock even the first review. A row lock on an empty inventory would let
// two writers append competing roots before the projection rejected one.
func (s *Store) CheckApplicationCatalogTx(ctx context.Context, tx pgx.Tx, tenantID, app, previous, source, revision string, observed time.Time) (json.RawMessage, error) {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "application-catalog/"+tenantID+"/"+app); err != nil {
		return nil, err
	}
	var current string
	var catalog json.RawMessage
	var seen bool
	var last *string
	err := tx.QueryRow(ctx, `SELECT coalesce(head.review_id,''), head.seen_at, head.catalog, EXISTS (
 SELECT 1 FROM application_catalog_reviews
 WHERE tenant_id=$1 AND application_id=$2 AND catalog->>'source'=$3 AND catalog->>'revision'=$4
 ) FROM (SELECT 1) root
 LEFT JOIN LATERAL (
 SELECT review_id,catalog,catalog->>'observed_at' AS seen_at FROM application_catalog_reviews
 WHERE tenant_id=$1 AND application_id=$2 ORDER BY sequence DESC LIMIT 1
 ) head ON true`, tenantID, app, source, revision).Scan(&current, &last, &catalog, &seen)
	if err != nil {
		return nil, err
	}
	if current != previous || seen {
		return nil, ErrCatalogReviewConflict
	}
	if last != nil {
		// Preserve the producer's precision. Converting to timestamptz
		// would round different observations to the same microsecond.
		instant, err := time.Parse(time.RFC3339Nano, *last)
		if err != nil {
			return nil, err
		}
		if observed.Before(instant) {
			return nil, ErrCatalogReviewConflict
		}
	}
	return catalog, nil
}

func (s *Store) ApplyApplicationCatalogReviewTx(ctx context.Context, tx pgx.Tx, tenantID, app string, sequence uint64, r ApplicationCatalogReview, catalog json.RawMessage) error {
	// The projection framework owns event deduplication. Require the original
	// predecessor to be present and current when reconstructing a chain.
	tag, err := tx.Exec(ctx, `INSERT INTO application_catalog_reviews
 (tenant_id,application_id,review_id,previous_review_id,reviewed_at,reviewer,sequence,catalog_sha256,catalog)
 SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb
 WHERE coalesce((SELECT review_id FROM application_catalog_reviews WHERE tenant_id=$1 AND application_id=$2 ORDER BY sequence DESC LIMIT 1),'')=$4
 AND NOT EXISTS(SELECT 1 FROM application_catalog_reviews WHERE tenant_id=$1 AND application_id=$2 AND sequence >= $7)`,
		tenantID, app, r.ReviewID, r.PreviousReviewID, r.ReviewedAt, r.Reviewer, sequence, r.CatalogSHA256, catalog)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrCatalogReviewConflict
	}
	return nil
}

// The history and observed identities share the caller's read-only snapshot.
// Looking up an old scope never changes the active one.
func readCatalogHistory(ctx context.Context, tx pgx.Tx, tenantID, app, selected string) (CatalogHistory, error) {
	var h CatalogHistory
	err := tx.QueryRow(ctx, `SELECT review_id FROM application_catalog_reviews
 WHERE tenant_id=$1 AND application_id=$2 ORDER BY sequence DESC LIMIT 1`, tenantID, app).Scan(&h.Active)
	if errors.Is(err, pgx.ErrNoRows) {
		if selected != "" {
			return h, ErrCatalogReviewMissing
		}
		return h, nil
	}
	if err != nil {
		return h, err
	}
	if selected == "" {
		selected = h.Active
	}
	r := &h.Selected
	err = tx.QueryRow(ctx, `SELECT r.review_id,r.previous_review_id,r.reviewed_at,r.reviewer,r.catalog_sha256,r.catalog,p.catalog,
 CASE WHEN p.review_id IS NOT NULL THEN jsonb_build_object(
 'review_id',p.review_id, 'previous_review_id',p.previous_review_id, 'reviewed_at',p.reviewed_at,
 'reviewer',p.reviewer,'catalog_sha256',p.catalog_sha256) END
 FROM application_catalog_reviews r
 LEFT JOIN application_catalog_reviews p ON p.tenant_id=r.tenant_id AND p.application_id=r.application_id AND p.review_id=r.previous_review_id
 WHERE r.tenant_id=$1 AND r.application_id=$2 AND r.review_id=$3`, tenantID, app, selected).Scan(&r.ReviewID, &r.PreviousReviewID, &r.ReviewedAt, &r.Reviewer, &r.CatalogSHA256, &h.Catalog, &h.Previous, &h.Predecessor)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && r.PreviousReviewID != "" && len(h.Previous) == 0) {
		return h, ErrCatalogReviewMissing
	}
	return h, err
}

// ApplicationReviewRecorded confirms that a published review is also
// available to the operator. A matching event may predate the SQL commit.
func (s *Store) ApplicationReviewRecorded(ctx context.Context, tenantID, app string, want ApplicationCatalogReview) (bool, error) {
	var recorded bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM application_catalog_reviews
            WHERE tenant_id=$1 AND application_id=$2 AND review_id=$3
              AND previous_review_id=$4 AND catalog_sha256=$5 AND reviewer=$6)`,
			tenantID, app, want.ReviewID, want.PreviousReviewID, want.CatalogSHA256, want.Reviewer).Scan(&recorded)
	})
	return recorded, err
}
