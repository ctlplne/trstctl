// SPDX-License-Identifier: BUSL-1.1

package api

import "context"

// namePeople adds, beside the requester's identity-provider ID, the name and address that
// the person's sign-in brought, so that a second person knows who asks.
func (a *API) namePeople(ctx context.Context, tenantID string, items []ApprovalRequestRecord) error {
	if a.store == nil || len(items) == 0 {
		return nil
	}
	subjects := make([]string, 0, len(items))
	for _, item := range items {
		subjects = append(subjects, item.Requester)
	}
	people, err := a.store.SignInNames(ctx, tenantID, subjects)
	if err != nil {
		return err
	}
	for i := range items {
		items[i].RequesterPerson = people[items[i].Requester]
	}
	return nil
}
