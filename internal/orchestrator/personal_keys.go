// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"time"

	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// SetPersonalKeys records an organization's rule for personal access keys.
func (o *Orchestrator) SetPersonalKeys(ctx context.Context, tenantID string, enabled bool, maxLifetime, signInMaxAge time.Duration, assistantKeys, setBy string) error {
	if assistantKeys == store.AssistantKeysRead {
		assistantKeys = ""
	}
	raw, err := json.Marshal(projections.PersonalKeysSet{
		Enabled: enabled, MaxLifetimeSeconds: int64(maxLifetime / time.Second), SignInMaxAgeSeconds: int64(signInMaxAge / time.Second), AssistantKeys: assistantKeys, SetBy: setBy, SetAt: time.Now().UTC(),
	})
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, projections.EventPersonalKeysSet, tenantID, raw)
	return err
}
