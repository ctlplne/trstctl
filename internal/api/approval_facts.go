// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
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
	facts := [][2]string{
		{"certificate authority", authority},
		{"common name", csr.CommonName},
		{"DNS names", strings.Join(csr.DNSNames, ", ")},
		{"IP addresses", strings.Join(csr.IPAddresses, ", ")},
		{"email addresses", strings.Join(csr.EmailAddresses, ", ")},
		{"URIs", strings.Join(csr.URIs, ", ")},
		{"key algorithm", csr.KeyAlgorithm},
		{"lifetime", lifetimeWords(ttlSeconds)},
		{"certificate profile", profileName},
	}
	var lines []string
	for _, fact := range facts {
		if value := mcpPlainText(fact[1]); value != "" {
			lines = append(lines, askedPrefix+fact[0]+": "+value)
		}
	}
	return lines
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
		identityID, profile := migrationMember(ref)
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
		out = append(out, approvalAsked{Argument: "certificate " + strconv.Itoa(members), Text: mcpPlainText(name + " (profile " + profile + ")")})
	}
	if members > maxFactMembers {
		out = append(out, approvalAsked{Argument: "more certificates", Text: strconv.Itoa(members - maxFactMembers)})
	}
	return out
}

// migrationMember reads the identity and profile of one gated member from its evidence line.
func migrationMember(ref string) (identityID, profile string) {
	fields := strings.Split(ref, ":")
	if len(fields) < 2 || (fields[0] != "member" && fields[0] != "asset") {
		return "", ""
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
		}
	}
	return identityID, profile
}

// maxFactNames bounds how many secrets one request names to its reviewer.
const maxFactNames = 20

// secretsAsked names, without their values, what a promotion or a sync would do to each secret. It
// is part of the request's digest: the plan that a reviewer read is the plan that is applied.
func secretsAsked(changes [][2]string) []string {
	var lines []string
	more := 0
	for _, change := range changes {
		if change[1] == "unchanged" {
			continue
		}
		if len(lines) == maxFactNames {
			more++
			continue
		}
		lines = append(lines, askedPrefix+"secret "+strconv.Itoa(len(lines)+1)+": "+mcpPlainText(change[1]+" "+change[0]))
	}
	if more > 0 {
		lines = append(lines, askedPrefix+"more secrets: "+strconv.Itoa(more))
	}
	return lines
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
