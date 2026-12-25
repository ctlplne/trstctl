// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/privacyref"
	"trstctl.com/trstctl/internal/store"
)

func TestOtherPersonsDeliveryFailureStaysHiddenFromAPersonWhoOnlyAnswers(t *testing.T) {
	const tenant = "tenant-1"
	caller := func(permissions ...authz.Permission) context.Context {
		role := authz.Role{Name: "answers", Permissions: permissions}
		p := authz.Principal{TenantID: tenant, Subject: "ana", Grants: []authz.Grant{{Role: role, Scope: authz.Scope{TenantID: tenant}}}}
		return context.WithValue(context.Background(), principalCtxKey, p)
	}
	failed := func(destination, responder string) store.NotificationOutboxRecord {
		return store.NotificationOutboxRecord{TenantID: tenant, Destination: destination, Status: "dead", ResponderRef: responder}
	}
	answers := caller(authz.NotificationsRead, authz.NotificationsWrite)
	own, other := privacyref.SubjectRef(tenant, "ana"), privacyref.SubjectRef(tenant, "ben")
	for _, tc := range []struct {
		name string
		ctx  context.Context
		row  store.NotificationOutboxRecord
		want bool
	}{
		{"a colleague's failed request", answers, failed(notify.DestinationExpiryOwner, other), true},
		{"the caller's own failed request", answers, failed(notify.DestinationExpiryOwner, own), false},
		{"a failed mail that names nobody", answers, failed(notify.DestinationOwnership, ""), true},
		{"a failure of the team mail", answers, failed(notify.DestinationExpiry, ""), false},
		{"a mail that was sent", answers, store.NotificationOutboxRecord{TenantID: tenant, Destination: notify.DestinationExpiryOwner, Status: "sent", ResponderRef: other}, false},
		{"somebody who reads the directory", caller(authz.NotificationsRead, authz.OwnersRead), failed(notify.DestinationExpiryOwner, other), false},
	} {
		if got := otherPersonsDeliveryFailure(tc.ctx, tc.row); got != tc.want {
			t.Errorf("%s: hidden = %t, want %t", tc.name, got, tc.want)
		}
	}
}
