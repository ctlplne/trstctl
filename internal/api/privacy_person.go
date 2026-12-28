// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// personEventTypes are the events that hold a person's account name together with a mail
// address, a display name or a provider subject. The current records keep only the latest of
// these; the history keeps the former ones.
var personEventTypes = []string{
	projections.EventTenantMemberUpserted, projections.EventTenantMemberOffboarded,
	projections.EventAdministratorInvitationAccepted, projections.EventMemberInvitationAccepted, projections.EventProviderInvitationAccepted,
	projections.EventSSOSignInSucceeded, projections.EventSCIMWritebackRecorded,
}

// personFields says which kind of name a field of those events holds.
var personFields = map[string]string{
	"email": privacy.NameMail, "display_name": privacy.NameDisplay,
	"user_name": privacy.NameAccount, "external_id": privacy.NameProviderSubject,
}

// personNamed reads one payload that names an account into a person record.
func personNamed(source string, data []byte) (privacy.PersonRecord, bool) {
	var payload struct {
		Subject     string `json:"subject"`
		Email       string `json:"email"`
		DisplayName string `json:"display_name"`
		UserName    string `json:"user_name"`
		SCIM        *struct {
			UserName   string `json:"user_name"`
			ExternalID string `json:"external_id"`
		} `json:"scim"`
	}
	if json.Unmarshal(data, &payload) != nil || payload.Subject == "" || privacy.IsPlaceholder(payload.Subject) {
		return privacy.PersonRecord{}, false
	}
	values := map[string]string{"email": payload.Email, "display_name": payload.DisplayName, "user_name": payload.UserName}
	if payload.SCIM != nil {
		values["user_name"], values["external_id"] = payload.SCIM.UserName, payload.SCIM.ExternalID
	}
	record := privacy.PersonRecord{Source: source, Holder: payload.Subject, Names: map[string][]string{privacy.NameAccount: {payload.Subject}}}
	for field, value := range values {
		if value != "" && !strings.EqualFold(value, payload.Subject) {
			record.Names[personFields[field]] = append(record.Names[personFields[field]], value)
		}
	}
	return record, true
}

// personRecords collects what the current records and the history say about who has which name.
func (a *API) personRecords(ctx context.Context, tenantID string) ([]privacy.PersonRecord, error) {
	records, err := a.store.ListPrivacyPersonRecords(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if a.log == nil {
		return records, nil
	}
	through, err := a.log.LastSequence(ctx)
	if err != nil || through == 0 {
		return records, err
	}
	err = a.log.ReplayTenantTypesThrough(ctx, tenantID, 1, through, personEventTypes, func(e events.Event) error {
		if record, ok := personNamed("history", e.Data); ok {
			records = append(records, record)
		}
		return nil
	})
	return records, err
}

// resolvePrivacyPerson finds the names of the person called subject. confirmed, when the caller
// sent it, is the part of them they want covered; the subject itself always is.
func (a *API) resolvePrivacyPerson(ctx context.Context, tenantID, subject string, confirmed []string) (privacy.Person, []string, error) {
	records, err := a.personRecords(ctx, tenantID)
	if err != nil {
		return privacy.Person{}, nil, err
	}
	person := privacy.ResolvePerson(subject, records)
	names := []string{subject}
	found := make([]string, 0, len(person.Names))
	for _, name := range person.Names {
		found = append(found, name.Value)
	}
	if confirmed == nil {
		confirmed = found
	}
	for _, name := range confirmed {
		if !slices.Contains(found, name) {
			return person, nil, errStatus(http.StatusConflict, "a confirmed name is no longer one of this person's; review it again")
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return person, names, nil
}

// exportPrivacyPerson is one export over every name. A record that two names match appears once.
func (a *API) exportPrivacyPerson(ctx context.Context, tenantID string, names []string) (store.PrivacySubjectExport, error) {
	var out store.PrivacySubjectExport
	for i, name := range names {
		export, err := a.store.SelectPrivacySubjectExport(ctx, tenantID, name)
		if err != nil {
			return store.PrivacySubjectExport{}, err
		}
		export = withoutErasureApprovals(export)
		if i == 0 {
			out = export
			continue
		}
		mergePrivacyExport(&out, export)
	}
	return out, nil
}

// mergePrivacyExport adds the records of one more name to an export.
func mergePrivacyExport(into *store.PrivacySubjectExport, more store.PrivacySubjectExport) {
	sum := func(counts map[string]int) {
		for name, n := range counts {
			into.Counts[name] += n
		}
	}
	sum(more.Counts)
	// The lists that hold the records themselves are joined without repeats, and their counts
	// follow what they hold.
	join := func(list any, extra any, names ...string) {
		to, from := reflect.ValueOf(list).Elem(), reflect.ValueOf(extra)
		for i := 0; i < from.Len(); i++ {
			item := from.Index(i)
			known := false
			for j := 0; j < to.Len() && !known; j++ {
				known = reflect.DeepEqual(to.Index(j).Interface(), item.Interface())
			}
			if known {
				for _, name := range names {
					into.Counts[name]--
				}
				continue
			}
			to.Set(reflect.Append(to, item))
		}
	}
	join(&into.Owners, more.Owners, "owners")
	join(&into.Identities, more.Identities, "identities")
	join(&into.Certificates, more.Certificates, "certificates")
	join(&into.SSHKeys, more.SSHKeys, "ssh_keys")
	join(&into.Attestations, more.Attestations, "attestations")
	join(&into.Members, more.Members, "tenant_members")
	join(&into.Tokens, more.Tokens, "api_tokens")
	join(&into.Approvals, more.Approvals, "approvals")
	join(&into.ReadModels, more.ReadModels, "read_models")
	for _, mention := range more.Mentions {
		at := slices.IndexFunc(into.Mentions, func(m store.PrivacyMention) bool { return m.Table == mention.Table })
		if at < 0 {
			into.Mentions = append(into.Mentions, mention)
		} else {
			into.Mentions[at].Rows += mention.Rows
		}
	}
	for _, category := range more.Truncated {
		if !slices.Contains(into.Truncated, category) {
			into.Truncated = append(into.Truncated, category)
		}
	}
	for name, n := range into.Counts {
		if n <= 0 {
			delete(into.Counts, name)
		}
	}
}
