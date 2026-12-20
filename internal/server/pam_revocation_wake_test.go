// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

func TestPAMRevocationWakeCoalescesProjectedOutcomes(t *testing.T) {
	svc := &pamService{revocationWake: make(chan struct{}, 1)}
	d := secretIntegrationOutboxDispatcher{wakePAMRevocations: svc.wakeRevocations}
	lease := store.DynamicSecretLease{IdempotencyKey: "pam-postgres:synthetic"}
	d.notifyPAMRevocation(lease, errors.New("projection pending"))
	d.notifyPAMRevocation(store.DynamicSecretLease{IdempotencyKey: "ordinary"}, nil)
	if len(svc.revocationWake) != 0 {
		t.Fatal("unrelated or uncommitted outcome woke the worker")
	}
	for range 200 {
		d.notifyPAMRevocation(lease, nil)
	}
	if len(svc.revocationWake) != 1 {
		t.Fatal("expected one pending wake for a burst")
	}
	<-svc.revocationWake
	svc.wakeRevocations()
	if len(svc.revocationWake) != 1 {
		t.Fatal("a later request did not schedule another pass")
	}
}
