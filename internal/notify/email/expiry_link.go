// SPDX-License-Identifier: BUSL-1.1

package email

import (
	"fmt"
	"strings"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/tenantview"
)

// expiryReview gives a responder the same notification number the tenant
// sees in the console. An outbox rebuild can change that number, so the
// console must also match the certificate and the immutable email receipt.
// The path identifies a read. It carries no origin or authorization.
func expiryReview(alert notify.Alert, delivery notify.NotificationDeliveryReceipt) string {
	if alert.Kind != notify.KindCertificateExpiry || alert.TenantID == "" || alert.TenantID != delivery.TenantID ||
		delivery.Channel != "email" || delivery.OutboxID == nil ||
		(delivery.Destination != notify.DestinationExpiry && delivery.Destination != notify.DestinationExpiryOwner) {
		return ""
	}
	id, err := uuid.Parse(alert.CertificateID)
	if err != nil || id == uuid.Nil || id.String() != alert.CertificateID {
		return ""
	}
	digest, ok := strings.CutPrefix(delivery.ID, "notification.delivery:")
	if !ok || len(digest) != 64 || strings.Trim(digest, "0123456789abcdef") != "" {
		return ""
	}
	shown := tenantview.MaskID(alert.TenantID, tenantview.OutboxID, *delivery.OutboxID)
	if shown == 0 {
		return ""
	}
	path := fmt.Sprintf("/notifications?expiry=%d&certificate=%s&delivery=%s", shown, id, digest)
	if alert.LinkBase != "" {
		return fmt.Sprintf("\n\nCertificate ID %s\nOpen the warning here. Opening it leaves responsibility unchanged.\n%s%s", id, alert.LinkBase, path)
	}
	return fmt.Sprintf("\n\nCertificate ID %s\nSign in to your usual trstctl console, open Notifications and look for the warning about this certificate ID. Opening it leaves responsibility unchanged.", id)
}
