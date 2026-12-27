// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/privacy"
)

// ListPrivacyPersonRecords returns every current record of a tenant that says which names belong
// to one person: members, people who sign in through an identity provider, and the owners and
// contacts that have a mail address.
func (s *Store) ListPrivacyPersonRecords(ctx context.Context, tenantID string) ([]privacy.PersonRecord, error) {
	if tenantID == "" {
		return nil, fmt.Errorf("store: person records require a tenant id (AN-1)")
	}
	var out []privacy.PersonRecord
	add := func(source, holder string, names map[string]string) {
		record := privacy.PersonRecord{Source: source, Holder: holder, Names: map[string][]string{}}
		for kind, value := range names {
			if value != "" && !privacy.IsPlaceholder(value) {
				record.Names[kind] = []string{value}
			}
		}
		if len(record.Names) > 0 {
			out = append(out, record)
		}
	}
	// other keeps a name that repeats the account name from being listed as a second one.
	other := func(account, value string) string {
		if strings.EqualFold(account, value) {
			return ""
		}
		return value
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT 'members', subject, display_name, email,
			       coalesce(scim_identity->>'user_name', ''), coalesce(scim_identity->>'external_id', '')
			  FROM tenant_members WHERE tenant_id = $1
			UNION ALL
			SELECT 'sign-ins', subject, display_name, email, '', ''
			  FROM sso_people WHERE tenant_id = $1`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var source, subject, display, mail, userName, external string
			if err := rows.Scan(&source, &subject, &display, &mail, &userName, &external); err != nil {
				return err
			}
			if privacy.IsPlaceholder(subject) {
				continue
			}
			add(source, subject, map[string]string{
				privacy.NameAccount: subject, privacy.NameDisplay: other(subject, display), privacy.NameMail: other(subject, mail),
			})
			add(source, subject, map[string]string{
				privacy.NameAccount: subject, privacy.NameProviderSubject: other(subject, external), privacy.NameDisplay: other(subject, userName),
			})
		}
		if err := rows.Err(); err != nil {
			return err
		}
		// An owner that is a person belongs to whoever has its address. A team or service with
		// the same address is somebody else, so the address is then shared.
		owners, err := tx.Query(ctx, `SELECT id::text, kind, name, email FROM owners WHERE tenant_id = $1 AND email <> ''`, tenantID)
		if err != nil {
			return err
		}
		defer owners.Close()
		holders := map[string]string{}
		for _, record := range out {
			for _, mail := range record.Names[privacy.NameMail] {
				holders[strings.ToLower(mail)] = record.Holder
			}
			for _, account := range record.Names[privacy.NameAccount] {
				holders[strings.ToLower(account)] = record.Holder
			}
		}
		for owners.Next() {
			var id, kind, name, mail string
			if err := owners.Scan(&id, &kind, &name, &mail); err != nil {
				return err
			}
			holder := "owner " + name
			display := ""
			if OwnerKind(kind) == OwnerUser {
				if account, ok := holders[strings.ToLower(mail)]; ok {
					holder = account
				} else {
					holder = mail
				}
				display = name
			}
			add("owners", holder, map[string]string{privacy.NameMail: mail, privacy.NameDisplay: display})
		}
		return owners.Err()
	})
	return out, err
}
