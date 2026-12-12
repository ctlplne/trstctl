// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// BackendRevision refers to an existing immutable target revision. No
// destination configuration, supplied URL or credential is copied into an event.
type BackendRevision struct {
	TargetID string `json:"target_id"`
	Revision string `json:"revision"`
}

type ApplicationBackendReview struct {
	ReviewID   string            `json:"review_id"`
	ReviewedAt time.Time         `json:"reviewed_at"`
	Backends   []BackendRevision `json:"backends"`
}

var ErrBackendReviewConflict = errors.New("application backend review changed")

const MaxApplicationBackends = 100

func ValidBackendRevisions(refs []BackendRevision) bool {
	if len(refs) == 0 || len(refs) > MaxApplicationBackends {
		return false
	}
	seen := make(map[string]bool, len(refs))
	for _, ref := range refs {
		id, err := uuid.Parse(ref.TargetID)
		if err != nil || id.String() != ref.TargetID || seen[ref.TargetID] || ref.Revision == "" || len(ref.Revision) > 256 {
			return false
		}
		seen[ref.TargetID] = true
	}
	return true
}

func backendAddressKey(address string) string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil {
		return ""
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 {
		return ""
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" {
		return ""
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
	}
	return net.JoinHostPort(host, strconv.FormatUint(number, 10))
}

// CheckBackendReviewTx binds the submitted revision IDs to live, separately
// addressable targets under the same locks used to admit the review event.
func (s *Store) CheckBackendReviewTx(ctx context.Context, tx pgx.Tx, tenantID, identityID, previous string, refs []BackendRevision) error {
	if !ValidBackendRevisions(refs) {
		return ErrBackendReviewConflict
	}
	var active, bound string
	if err := tx.QueryRow(ctx, `SELECT coalesce(application_backend_review->>'review_id',''),
		coalesce(attributes->>'deployment_target_id','') FROM identities
		WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, tenantID, identityID).Scan(&active, &bound); err != nil {
		return err
	}
	if previous != active {
		return fmt.Errorf("%w. Reload the current membership before replacing it", ErrBackendReviewConflict)
	}
	ids := make([]string, 0, len(refs))
	revisions := map[string]string{}
	for _, ref := range refs {
		ids = append(ids, ref.TargetID)
		revisions[ref.TargetID] = ref.Revision
	}
	if bound != "" && revisions[bound] == "" {
		return fmt.Errorf("%w. Include the configured deployment target", ErrBackendReviewConflict)
	}
	rows, err := tx.Query(ctx, `SELECT id::text,revision_id,coalesce(config->>'verify_address','') FROM deployment_targets
		WHERE tenant_id=$1 AND id=ANY($2::uuid[]) AND enabled ORDER BY id FOR SHARE`, tenantID, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var id, revision, address string
		if err := rows.Scan(&id, &revision, &address); err != nil {
			return err
		}
		key := backendAddressKey(address)
		if key == "" || seen[key] {
			return fmt.Errorf("%w. Each backend needs a distinct verification host and port", ErrBackendReviewConflict)
		}
		if revision != revisions[id] {
			return fmt.Errorf("%w. Reload changed destination revisions", ErrBackendReviewConflict)
		}
		seen[key] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(seen) != len(refs) {
		return fmt.Errorf("%w. Review disabled or unavailable destinations", ErrBackendReviewConflict)
	}
	return nil
}

// ApplyApplicationBackendReviewTx is only called by the projection. A replay
// of an earlier membership cannot silently remove a newer member.
func (s *Store) ApplyApplicationBackendReviewTx(ctx context.Context, tx pgx.Tx, tenantID, identityID string, review ApplicationBackendReview, sequence uint64) error {
	if sequence == 0 || review.ReviewID == "" || review.ReviewedAt.IsZero() || !ValidBackendRevisions(review.Backends) {
		return errors.New("incomplete backend review")
	}
	raw, err := json.Marshal(review)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE identities SET application_backend_review=$3::jsonb,application_backend_sequence=$4
		WHERE tenant_id=$1 AND id=$2 AND application_backend_sequence<$4`, tenantID, identityID, raw, sequence)
	return err
}

// ApplicationBackend is the reviewed version alongside the current target.
// Deleted, disabled or changed members are retained in the comparison.
type ApplicationBackend struct {
	BackendRevision
	Name, Address, ServerName string
	Current                   bool
}

func (s *Store) ApplicationBackends(ctx context.Context, tenantID, identityID string) (ApplicationBackendReview, []ApplicationBackend, error) {
	var review ApplicationBackendReview
	var members []ApplicationBackend
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		review, members, err = applicationBackendsTx(ctx, tx, tenantID, identityID)
		return err
	})
	return review, members, err
}

func applicationBackendsTx(ctx context.Context, tx pgx.Tx, tenantID string, identityID string) (ApplicationBackendReview, []ApplicationBackend, error) {
	var review ApplicationBackendReview
	var members []ApplicationBackend
	rows, err := tx.Query(ctx, `SELECT i.application_backend_review->>'review_id',
			(i.application_backend_review->>'reviewed_at')::timestamptz,
			b.item->>'target_id',b.item->>'revision',coalesce(r.name,''),coalesce(r.config->>'verify_address',''),coalesce(r.config->>'verify_server_name',''),
            coalesce(d.enabled AND d.revision_id=r.revision_id,false)
			FROM identities i
			CROSS JOIN LATERAL jsonb_array_elements(i.application_backend_review->'backends') WITH ORDINALITY AS b(item,n)
			LEFT JOIN deployment_target_revisions r ON r.tenant_id=i.tenant_id AND r.target_id=(b.item->>'target_id')::uuid AND r.revision_id=b.item->>'revision'
			LEFT JOIN deployment_targets d ON d.tenant_id=i.tenant_id AND d.id=r.target_id
			WHERE i.tenant_id=$1 AND i.id=$2 ORDER BY b.n`, tenantID, identityID)
	if err != nil {
		return ApplicationBackendReview{}, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var member ApplicationBackend
		if err := rows.Scan(&review.ReviewID, &review.ReviewedAt, &member.TargetID, &member.Revision, &member.Name, &member.Address, &member.ServerName, &member.Current); err != nil {
			return ApplicationBackendReview{}, nil, err
		}
		review.Backends = append(review.Backends, member.BackendRevision)
		members = append(members, member)
	}
	return review, members, rows.Err()
}
