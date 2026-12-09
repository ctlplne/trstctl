// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

var ErrOrganizationName = errors.New("choose an organization name between 1 and 128 characters without control characters")

func (o *Orchestrator) RenameTenant(ctx context.Context, tenantID, name string) error {
	name = strings.TrimSpace(name)
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > 128 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return ErrOrganizationName
	}
	return o.recordSetupDecision(ctx, tenantID, projections.EventTenantRenamed, projections.TenantRenamed{Name: name})
}

func (o *Orchestrator) SetSetupGuideCompletion(ctx context.Context, tenantID string, completed bool) error {
	return o.recordSetupDecision(ctx, tenantID, projections.EventSetupGuideCompletionSet, projections.SetupGuideCompletionSet{Completed: completed})
}

func (o *Orchestrator) SelectSetupIssuer(ctx context.Context, tenantID, source, id string) error {
	named := (source == "private" || source == "external") && id != ""
	deferred := source == "deferred" && id == ""
	if !named && !deferred {
		return errors.New("setup issuer needs an exact private or external authority, or an explicit deferral")
	}
	return o.recordSetupDecision(ctx, tenantID, projections.EventSetupIssuerSelected, projections.SetupIssuerSelected{Source: source, ID: id})
}

func (o *Orchestrator) ConfirmSetupKeyBackup(ctx context.Context, tenantID string) error {
	return o.recordSetupDecision(ctx, tenantID, projections.EventKeyBackupConfirmed, projections.KeyBackupConfirmed{})
}

func (o *Orchestrator) recordSetupDecision(ctx context.Context, tenantID, eventType string, decision any) error {
	raw, err := json.Marshal(decision)
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, eventType, tenantID, raw)
	return err
}

// QueueKeyBackupReminder rechecks the clock and receipt inside the same fence
// as confirmation. An overdue install receives its latest due reminder once.
func (o *Orchestrator) QueueKeyBackupReminder(ctx context.Context, tenantID string, now time.Time) error {
	return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := o.store.LockKeyBackupDecisionTx(ctx, tx, tenantID); err != nil {
			return err
		}
		window, err := o.store.KeyBackupReminderWindowTx(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		day := window.DueDay(now)
		if day == 0 {
			return nil
		}
		// A tenant UUID may be re-registered after erasure. Bind the durable
		// command to this registration without publishing a global event offset.
		binding := tenantID + "/" + strconv.FormatUint(window.Registration, 10) + "/" + strconv.Itoa(day)
		id := "setup-key-backup/" + crypto.SHA256Hex([]byte(binding))
		raw, err := json.Marshal(projections.KeyBackupReminder{Day: day})
		if err != nil {
			return err
		}
		prior, found, err := o.log.EventByID(ctx, id)
		if err != nil {
			return err
		}
		if found {
			if prior.Type != projections.EventKeyBackupReminder || prior.TenantID != tenantID || !bytes.Equal(prior.Data, raw) {
				return errors.New("saved key backup reminder differs from the pending decision")
			}
			return o.proj.ApplyTx(ctx, tx, prior)
		}
		var saved events.Event
		return o.emitPreparedTx(ctx, tx, events.Event{ID: id, Type: projections.EventKeyBackupReminder, TenantID: tenantID, Data: raw}, false, &saved)
	})
}
