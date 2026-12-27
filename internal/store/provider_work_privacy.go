// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
)

// ProviderActorSuffix follows a provider's person in a name that says whose they are.
const ProviderActorSuffix = authz.ProviderMark

// eraseProviderWorkPeople takes a person out of the work sessions that the tenant's row of
// provider permissions keeps: who worked, under which identifier, who ended it, and what the
// reason says. A rebuild replays events that already carry the placeholder.
func eraseProviderWorkPeople(ctx context.Context, tx pgx.Tx, tenantID, subjectRef, placeholder string) error {
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT work FROM tenant_provider_permissions WHERE tenant_id = $1 FOR UPDATE`, tenantID).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var work []ProviderWork
	if err := json.Unmarshal(raw, &work); err != nil {
		return err
	}
	changed := false
	redact := func(value string) string {
		name, suffix := value, ""
		if trimmed, ok := strings.CutSuffix(value, ProviderActorSuffix); ok {
			name, suffix = trimmed, ProviderActorSuffix
		}
		if !subjectValueMatches(tenantID, subjectRef, name) {
			return value
		}
		changed = true
		return placeholder + suffix
	}
	for i := range work {
		work[i].Operator, work[i].OperatorID, work[i].EndedBy = redact(work[i].Operator), redact(work[i].OperatorID), redact(work[i].EndedBy)
		texts := []*string{&work[i].Reason}
		for k := range work[i].Made {
			texts = append(texts, &work[i].Made[k].Action, &work[i].Made[k].Path)
		}
		for _, text := range texts {
			if next := redactSubjectTokens(tenantID, subjectRef, placeholder, *text); next != *text {
				*text, changed = next, true
			}
		}
	}
	if !changed {
		return nil
	}
	next, err := json.Marshal(work)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE tenant_provider_permissions SET work = $2::jsonb WHERE tenant_id = $1`, tenantID, string(next))
	return err
}
