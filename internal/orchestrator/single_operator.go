// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/projections"
)

// SetSingleOperator records whether the only operator of the tenant may
// approve their own requests. Each change is a tenant.single_operator.set
// event in the tenant's own history.
func (o *Orchestrator) SetSingleOperator(ctx context.Context, tenantID string, enabled bool, by string, reason ...string) (projections.SingleOperatorSet, error) {
	by = strings.TrimSpace(by)
	if by == "" {
		return projections.SingleOperatorSet{}, errors.New("orchestrator: a single-operator change needs the operator who made it")
	}
	set := projections.SingleOperatorSet{Enabled: enabled, SetBy: by, SetAt: time.Now().UTC(), Reason: strings.Join(reason, " ")}
	raw, err := json.Marshal(set)
	if err != nil {
		return projections.SingleOperatorSet{}, err
	}
	if _, err := o.emit(ctx, projections.EventSingleOperatorSet, tenantID, raw); err != nil {
		return projections.SingleOperatorSet{}, err
	}
	return set, nil
}
