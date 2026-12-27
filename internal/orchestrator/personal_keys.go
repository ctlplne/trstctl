// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"time"

	"trstctl.com/trstctl/internal/projections"
)

// SetPersonalKeys records an organization's rule for personal access keys.
func (o *Orchestrator) SetPersonalKeys(ctx context.Context, tenantID string, enabled bool, maxLifetime, signInMaxAge time.Duration, setBy string) error {
	raw, err := json.Marshal(projections.PersonalKeysSet{
		Enabled: enabled, MaxLifetimeSeconds: int64(maxLifetime / time.Second), SignInMaxAgeSeconds: int64(signInMaxAge / time.Second), SetBy: setBy, SetAt: time.Now().UTC(),
	})
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, projections.EventPersonalKeysSet, tenantID, raw)
	return err
}
