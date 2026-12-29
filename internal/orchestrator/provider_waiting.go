// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import "time"

// ProviderLicenseWaitClass is what an outbox row of a Provider delivery records
// while this program may not send it: it was built without the Provider services,
// or it has no current Provider license.
const ProviderLicenseWaitClass = "provider_license_required"

// providerWaitRecheck is how often a waiting delivery is looked at again. Looking
// costs one claim and sends nothing.
const providerWaitRecheck = time.Minute

// IsProviderDelivery reports whether an outbox destination is a Provider delivery
// to an outside system.
func IsProviderDelivery(destination string) bool {
	switch destination {
	case DestinationBillingSync, DestinationPSATicket, DestinationRMMInventory, DestinationRMMAction, DestinationDocRecord:
		return true
	}
	return false
}

type providerLicenseWait struct{}

func (providerLicenseWait) Error() string {
	return "waits for a current Provider license; nothing was sent"
}

func (providerLicenseWait) SafeDeliveryClass() string { return ProviderLicenseWaitClass }

// WaitForProviderLicense keeps an accepted delivery in the queue: nothing was
// sent, no attempt is used up, and it goes on when the license and its code are
// there again.
func WaitForProviderLicense() error {
	return DeferDeliveryUntil(providerLicenseWait{}, time.Now().Add(providerWaitRecheck))
}
