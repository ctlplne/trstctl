// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"fmt"
	"strings"

	"trstctl.com/trstctl/internal/tenantview"
)

// Failed host job numbers in renewal-failure alerts (C0543, M0067).
//
// The failed job is a row of the shared outbox, a counter of every tenant's
// work. A new alert carries the tenant's keyed reference in renewal_job_id
// (tenantview.EncodeRef, 2^52 or more) and names the tenant's own number, the
// one the API shows, in its detail text. An alert an older replica wrote
// carries the raw row ID in both. RenewalJobShown tells the shapes apart by
// magnitude and returns what a tenant is shown, so the API and every delivery
// channel name the same number for both.

// renewalJobDetail is the sentence that names the failed host job.
const renewalJobDetail = " Failed host job %d, attempt %d."

// RenewalJobRef is the value a new alert carries in renewal_job_id for outbox
// row id, and the tenant's own number for the detail text. ok is false when
// the row cannot be referenced; the caller must not fall back to the raw row.
func RenewalJobRef(tenantID string, row int64) (ref, shown int64, ok bool) {
	ref = tenantview.EncodeRef(tenantID, tenantview.OutboxID, row)
	shown = tenantview.MaskID(tenantID, tenantview.OutboxID, row)
	return ref, shown, row > 0 && tenantview.IsRef(ref) && shown > 0
}

// RenewalJobDetail is the detail sentence a new alert appends for the tenant's
// number of the failed job.
func RenewalJobDetail(shown int64, attempt int) string {
	return fmt.Sprintf(renewalJobDetail, shown, attempt)
}

// RenewalJobShown returns the failed host job number a tenant is shown and the
// alert's detail text to match, for an alert in either shape. A value that is
// neither a raw row nor a reference this deployment made for the tenant is
// shown as zero, never as itself.
func (a Alert) RenewalJobShown(tenantID string) (shown int64, detail string) {
	if a.RenewalJobID == 0 {
		return 0, a.Detail
	}
	if tenantview.IsRef(a.RenewalJobID) {
		row, ok := tenantview.DecodeRef(tenantID, tenantview.OutboxID, a.RenewalJobID)
		if !ok {
			return 0, a.Detail
		}
		// The text was written with the tenant's number already.
		return tenantview.MaskID(tenantID, tenantview.OutboxID, row), a.Detail
	}
	shown = tenantview.MaskID(tenantID, tenantview.OutboxID, a.RenewalJobID)
	written := fmt.Sprintf(renewalJobDetail, a.RenewalJobID, a.RenewalAttempt)
	return shown, strings.Replace(a.Detail, written, fmt.Sprintf(renewalJobDetail, shown, a.RenewalAttempt), 1)
}

// ForTenant returns the alert with its failed host job named the way the tenant
// is shown it (RenewalJobShown), for delivery to a channel.
func (a Alert) ForTenant(tenantID string) Alert {
	if a.RenewalJobID == 0 {
		return a
	}
	a.RenewalJobID, a.Detail = a.RenewalJobShown(tenantID)
	return a
}
