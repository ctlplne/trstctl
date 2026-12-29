// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"time"
	"unicode/utf8"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/secretsync"
	"trstctl.com/trstctl/internal/store"
)

// What a scoped sync does with a value that somebody changed at its target.
const (
	outsideChangeOverwrite = "overwrite"
	outsideChangeHold      = "hold"
	// scopedSyncHeld is the plan action of a value an automatic pass leaves alone.
	scopedSyncHeld = "held"
)

func outsideChangeText(hold bool) string {
	if hold {
		return outsideChangeHold
	}
	return outsideChangeOverwrite
}

type scopedSyncOutsideChange struct {
	key string
	// seen identifies the value found, by the plan's keyed binding, so that one
	// change raises one alert.
	seen  string
	since time.Time
	// deleting reports that the plan removes the key instead of writing it.
	deleting bool
}

// writtenByAnother reports that the target's value is not the one delivered last. A key with
// no delivery yet may still hold what a person put there before the sync took it over, which
// the plan already says.
func (a *API) writtenByAnother(ctx context.Context, tenantID string, scoped secretsync.ScopedTarget, target, key, current string) (outside, known bool, err error) {
	name, version, found, err := a.secrets.be.Store.LatestDeliveredSecretSync(ctx, tenantID, target, key)
	if err != nil || !found {
		return false, false, err
	}
	// A key that is to be deleted has a deleted source, whose values are kept for a while.
	sealed, found, err := a.secrets.be.Store.KeptSecretValue(ctx, tenantID, name, version)
	if err != nil || !found {
		return false, false, err
	}
	plain, err := a.secrets.open(ctx, tenantID, sealed, sealAAD(tenantID, name))
	if err != nil {
		return false, false, err
	}
	defer clear(plain)
	return current != secretsync.ScopedDigestOf(scoped, plain), true, nil
}

// noticeOutsideChanges queues one alert for every value an automatic pass found that it did
// not write, before anything is written over it.
func (a *API) noticeOutsideChanges(ctx context.Context, tenantID string, d store.SecretScopedSync, plan secretScopedSyncPlan) error {
	now := time.Now().UTC()
	for _, change := range plan.outside {
		detail := "The value of " + change.key + " at the target " + d.Target + " was changed outside trstctl. It was seen at " + notify.TimeText(now) + "."
		if a.secrets.be.WhoChangedSecret != nil {
			if who := a.secrets.be.WhoChangedSecret(ctx, tenantID, d.Target, change.key, change.since); who != "" {
				detail += " " + who
			}
		}
		switch {
		case d.HoldOutsideChange:
			detail += " trstctl keeps that value until a person applies the plan of the sync " + d.Name + " under /secrets."
		case change.deleting:
			detail += " The source of the key is gone, so trstctl deletes it (sync " + d.Name + ")."
		default:
			detail += " trstctl writes the value of the source over it (sync " + d.Name + ")."
		}
		operation := "secret-changed-outside:" + d.ID + ":" + change.key + ":" + change.seen
		payload, err := json.Marshal(notify.Alert{
			Kind: notify.KindSecretChangedOutside, TenantID: tenantID, OperationID: operation,
			Subject: change.key + " at " + d.Target, Severity: notify.AlertSeverityWarning, Detail: detail,
		})
		if err != nil {
			return err
		}
		if err := a.secrets.be.Store.EnqueueNoticeOnce(ctx, tenantID, notify.DestinationSecretSync, operation, payload); err != nil {
			return err
		}
	}
	return nil
}

// What a sync would find at its target, as its preview says.
const (
	writeNew     = "new"
	writeChanged = "changed"
	writeSame    = "same"
	writeForeign = "foreign"
	writeUnknown = "unknown"
)

// describeSecretWrite says what one delivery would write: whether the value is a text or
// bytes, and what the key at the target holds. The value is compared with the target only
// where trstctl wrote what is there, from a secret that the caller may read. Otherwise a
// preview would confirm a guess of somebody else's value, so it says the same for a value
// that is equal and one that is not. The value is opened only for this and is wiped.
func (a *API) describeSecretWrite(ctx context.Context, tenantID, targetID, remoteKey string, record store.Secret) (kind, atTarget string, err error) {
	value, err := a.secrets.open(ctx, tenantID, record.Sealed, sealAAD(tenantID, record.Name))
	if err != nil {
		return "", "", err
	}
	defer clear(value)
	kind = "binary"
	if utf8.Valid(value) && !bytes.ContainsRune(value, 0) {
		kind = "text"
	}
	target := a.secrets.syncTargets(tenantID)[targetID]
	if target == nil {
		return kind, writeUnknown, nil
	}
	scoped, ok := target.Scoped()
	if !ok || !secretsync.ScopedReadsBack(scoped) || secretsync.ScopedValidKey(scoped, remoteKey) != nil {
		return kind, writeUnknown, nil
	}
	exists, held, err := scoped.ReadDigest(ctx, remoteKey)
	switch {
	case err != nil:
		return kind, writeUnknown, nil
	case !exists:
		return kind, writeNew, nil
	}
	delivered, err := a.readableDeliveredDigest(ctx, tenantID, targetID, remoteKey, scoped)
	switch {
	case err != nil:
		return "", "", err
	case delivered == "" || delivered != held:
		return kind, writeForeign, nil
	case held == secretsync.ScopedDigestOf(scoped, value):
		return kind, writeSame, nil
	}
	return kind, writeChanged, nil
}

// readableDeliveredDigest is the digest of the value that trstctl delivered last under the
// key, or "" when it delivered none there or the caller may not read the secret it came from.
func (a *API) readableDeliveredDigest(ctx context.Context, tenantID, targetID, remoteKey string, scoped secretsync.ScopedTarget) (string, error) {
	name, version, found, err := a.secrets.be.Store.LatestDeliveredSecretSync(ctx, tenantID, targetID, remoteKey)
	if err != nil || !found || a.requireSecretRead(ctx, tenantID, name) != nil {
		return "", err
	}
	delivered, err := a.secrets.be.Store.GetSecretVersion(ctx, tenantID, name, version)
	if store.IsNotFound(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	plain, err := a.secrets.open(ctx, tenantID, delivered.Sealed, sealAAD(tenantID, name))
	if err != nil {
		return "", err
	}
	defer clear(plain)
	return secretsync.ScopedDigestOf(scoped, plain), nil
}
