// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
)

// shownSSHTrustFleetRollout returns a copy of a rollout whose hosts show the
// tenant's own form of each agent job ID (C0543, M0067). The stored view keeps
// the row ID: the source-evidence check compares it with the recorded event.
func shownSSHTrustFleetRollout(tenantID string, r store.SSHTrustFleetRollout) store.SSHTrustFleetRollout {
	if len(r.Hosts) == 0 {
		return r
	}
	hosts := make([]store.SSHTrustFleetHost, len(r.Hosts))
	copy(hosts, r.Hosts)
	for i := range hosts {
		hosts[i].JobID = shownJobID(tenantID, hosts[i].JobID)
	}
	r.Hosts = hosts
	return r
}

const accessActivityCursorEndpoint = "access-activity"

// sealAccessActivityCursor is the page cursor after a row. The row's time is
// the tenant's own; its event sequence counts every tenant's events, so it is
// sealed per tenant and endpoint (C0543).
func sealAccessActivityCursor(tenantID string, row store.AccessBundleActivity) string {
	text := row.At.UTC().Format(time.RFC3339Nano) + "|" + tenantview.SealCursor(tenantID, accessActivityCursorEndpoint, uint64(row.Sequence)) // #nosec G115 -- an event sequence is positive (CWE-190)
	return base64.RawURLEncoding.EncodeToString([]byte(text))
}

// openAccessActivityCursor reads a cursor sealAccessActivityCursor made for this
// tenant. Anything else, including a raw sequence, is refused.
func openAccessActivityCursor(tenantID, cursor string) (time.Time, int64, error) {
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return time.Time{}, 0, err
	}
	at, sealed, ok := strings.Cut(string(raw), "|")
	if !ok {
		return time.Time{}, 0, errors.New("malformed cursor")
	}
	when, err := time.Parse(time.RFC3339Nano, at)
	if err != nil {
		return time.Time{}, 0, err
	}
	n, ok := tenantview.OpenCursor(tenantID, accessActivityCursorEndpoint, sealed)
	if !ok || n > 1<<62 {
		return time.Time{}, 0, errors.New("cursor is not one this route returned")
	}
	return when, int64(n), nil // #nosec G115 -- bounded above (CWE-190)
}

// shownRenewalAlertDetail is an alert's detail text with the failed host job
// named by the tenant's own form of its ID. The alert was written with the
// outbox row ID in the text; the stored alert is not changed (C0543, M0067).
func shownRenewalAlertDetail(tenantID string, alert notify.Alert) string {
	if alert.RenewalJobID == 0 {
		return alert.Detail
	}
	written := fmt.Sprintf(" Failed host job %d, attempt %d.", alert.RenewalJobID, alert.RenewalAttempt)
	shown := fmt.Sprintf(" Failed host job %d, attempt %d.", tenantview.MaskID(tenantID, tenantview.OutboxID, alert.RenewalJobID), alert.RenewalAttempt)
	return strings.Replace(alert.Detail, written, shown, 1)
}

// shownServiceDependentRotation returns a copy of a dependent rotation whose
// manifest cursor position (an event sequence) is in the tenant's own form.
// Workers keep reading the stored row; only the view is masked (C0543).
func shownServiceDependentRotation(v store.ServiceDependentRotation) store.ServiceDependentRotation {
	v.ManifestCursorSequence = tenantview.Mask(v.TenantID, tenantview.StreamPosition, v.ManifestCursorSequence)
	return v
}
