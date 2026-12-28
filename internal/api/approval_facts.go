// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/approvalresource"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
)

// leafAsked says what a certificate request asks a CA to sign. The approval request keeps only
// the digest of the CSR, which tells its reviewer nothing.
func (a *API) leafAsked(ctx context.Context, tenantID, caID string, ttlSeconds int64, profileName string, csr crypto.CSRInfo) []string {
	authority := caID
	if a.store != nil {
		if ca, err := a.store.GetCAAuthority(ctx, tenantID, caID); err == nil {
			authority = ca.CommonName
		}
	}
	var asked approvalresource.Asked
	asked.Add("certificate authority", authority)
	asked = append(asked, csrAsked(csr)...)
	asked.Add("lifetime", lifetimeWords(ttlSeconds))
	asked.Add("certificate profile", profileName)
	return asked
}

// csrAsked names everything that a certificate request asks to have certified, each name whole
// and on a line of its own: nobody can agree to a name that was cut off.
func csrAsked(csr crypto.CSRInfo) approvalresource.Asked {
	var asked approvalresource.Asked
	asked.Add("common name", csr.CommonName)
	for _, names := range []struct {
		kind string
		all  []string
	}{
		{"DNS name", csr.DNSNames},
		{"IP address", csr.IPAddresses},
		{"email address", csr.EmailAddresses},
		{"URI", csr.URIs},
		{"extended key usage", csr.RequestedEKUs},
	} {
		if len(names.all) == 1 {
			asked.Add(names.kind, names.all[0])
			continue
		}
		asked.Each(names.kind, names.all, "")
	}
	asked.Add("key algorithm", csr.KeyAlgorithm)
	return asked
}

func lifetimeWords(seconds int64) string {
	const day = 24 * 60 * 60
	switch {
	case seconds <= 0:
		return ""
	case seconds%day == 0:
		return strconv.FormatInt(seconds/day, 10) + " " + plural(int(seconds/day), "day")
	case seconds%3600 == 0:
		return strconv.FormatInt(seconds/3600, 10) + " " + plural(int(seconds/3600), "hour")
	}
	return strconv.FormatInt(seconds, 10) + " seconds"
}

// maxFactMembers bounds how many certificates of one migration are named beside its request.
const maxFactMembers = 20

// migrationAsked names what a request to start a certificate migration would reissue: its evidence
// holds only IDs and digests.
func (a *API) migrationAsked(ctx context.Context, tenantID string, record ApprovalRequestRecord) []approvalAsked {
	if a.store == nil || (record.ResourceKind != "migration_run" && record.ResourceKind != "pqc_migration_run") {
		return nil
	}
	var out []approvalAsked
	members := 0
	for _, ref := range record.EvidenceRefs {
		if id, ok := strings.CutPrefix(ref, "authority:"); ok {
			if ca, err := a.store.GetCAAuthority(ctx, tenantID, id); err == nil {
				out = append(out, approvalAsked{Argument: "new certificate authority", Text: ca.CommonName})
			}
			continue
		}
		identityID, profile, replaced := migrationMember(ref)
		if identityID == "" {
			continue
		}
		members++
		if members > maxFactMembers {
			continue
		}
		name := identityID
		if identity, err := a.store.GetIdentity(ctx, tenantID, identityID); err == nil {
			name = identity.Name
		}
		if certificate, err := a.store.GetCertificate(ctx, tenantID, replaced); replaced != "" && err == nil {
			name = withFurtherNames(name, orchestrator.CertificateNames(certificate).All())
		}
		out = append(out, approvalAsked{Argument: "certificate " + strconv.Itoa(members), Text: mcpPlainText(name + " (profile " + profile + ")")})
	}
	if members > maxFactMembers {
		out = append(out, approvalAsked{Argument: "more certificates", Text: strconv.Itoa(members - maxFactMembers)})
	}
	return out
}

// withFurtherNames lists beside a name the others that the certificate has: the new one asks
// for all of them.
func withFurtherNames(name string, all []string) string {
	further := slices.DeleteFunc(slices.Clone(all), func(other string) bool { return strings.EqualFold(other, name) })
	if len(further) == 0 {
		return name
	}
	more := ""
	if len(further) > maxFactMembers {
		more = fmt.Sprintf(" and %d more", len(further)-maxFactMembers)
		further = further[:maxFactMembers]
	}
	return name + ", " + strings.Join(further, ", ") + more
}

// migrationMember reads the identity and profile of one gated member, and the certificate that
// it replaces, from its evidence line.
func migrationMember(ref string) (identityID, profile, replaced string) {
	fields := strings.Split(ref, ":")
	if len(fields) < 2 || (fields[0] != "member" && fields[0] != "asset") {
		return "", "", ""
	}
	if fields[0] == "member" {
		identityID = fields[1]
	}
	for i := 1; i+1 < len(fields); i++ {
		switch fields[i] {
		case "identity":
			identityID = fields[i+1]
		case "profile":
			profile = fields[i+1]
		case "predecessor":
			replaced, _, _ = strings.Cut(fields[i+1], "/")
		}
	}
	return identityID, profile, replaced
}

// promotionAsked names, without its value, what a promotion does to each secret. What stays as it
// is says nothing to the person who decides.
func promotionAsked(items []secretPromotionItem) approvalresource.Asked {
	var changes []string
	for _, item := range items {
		if item.Action != secretPromotionUnchanged {
			target := item.TargetName
			if item.TargetVersion > 0 {
				target += fmt.Sprintf(" (now version %d)", item.TargetVersion)
			}
			changes = append(changes, fmt.Sprintf("%s %s from %s (version %d)", item.Action, target, item.SourceName, item.SourceVersion))
		}
	}
	var asked approvalresource.Asked
	asked.Each("secret", changes, "none")
	return asked
}

// scopedSyncAsked is promotionAsked for the plan of a scoped sync.
func scopedSyncAsked(items []secretScopedSyncItem) approvalresource.Asked {
	var changes []string
	for _, item := range items {
		if item.Action == scopedSyncUnchanged {
			continue
		}
		line := item.Action + " " + item.Key
		if item.SourceName != "" {
			line += fmt.Sprintf(" from %s (version %d)", item.SourceName, item.SourceVersion)
		}
		changes = append(changes, line)
	}
	var asked approvalresource.Asked
	asked.Each("key", changes, "none")
	return asked
}

// keyAsked says which key a managed-key request is about: its evidence holds only digests.
func (a *API) keyAsked(ctx context.Context, tenantID string, record ApprovalRequestRecord) []approvalAsked {
	if a.store == nil || record.ResourceKind != "managed_key" {
		return nil
	}
	keys, err := a.store.ListManagedKeysPage(ctx, tenantID, "", "", maxFactKeys)
	if err != nil {
		return nil
	}
	for _, key := range keys {
		if key.KeyID != record.ResourceID {
			continue
		}
		return []approvalAsked{
			{Argument: "key", Text: mcpPlainText(key.KeyID)}, {Argument: "key provider", Text: mcpPlainText(key.Provider)},
			{Argument: "key algorithm", Text: mcpPlainText(key.Algorithm)}, {Argument: "key state", Text: mcpPlainText(key.State)},
			{Argument: "key version", Text: strconv.Itoa(key.Version)},
		}
	}
	return nil
}

// maxFactKeys bounds the search for the key of one request.
const maxFactKeys = 1000
