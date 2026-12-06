// SPDX-License-Identifier: BUSL-1.1

// Package privacyref holds tenant-bound subject reference helpers shared by the
// privacy read-model code and the event-log storage erasure path.
package privacyref

import (
	"encoding/hex"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
)

const erasedPrefix = "erased:"

// refDomain separates a subject reference from every other use of the key.
const refDomain = "trstctl.privacy.subject-ref.v2\x00"

// LegacySubjectRef is the unkeyed reference used before N0220. It remains the
// reference of a tenant registered before keyed references existed, so that
// tenant's stored rows and events keep matching. Anyone holding a legacy
// reference and a list of candidate subjects can recompute and match it.
func LegacySubjectRef(tenantID, subject string) string {
	return crypto.SHA256Hex([]byte(tenantID + "\x00" + subject))
}

// SubjectRef is the stable, tenant-bound identifier used when raw subject values
// must not be persisted. It is deterministic so projections and erasure selectors
// can correlate the same subject, but it is not the raw email/OIDC subject.
//
// It is an HMAC under the tenant's reference key. That key is derived from a
// random per-tenant value in the database and from the deployment key file,
// and it is destroyed when the tenant is offboarded. Someone holding a
// reference, an event-log export or a database backup, and a list of candidate
// subjects, cannot confirm a guess without the deployment key file (N0220).
//
// It is still a pseudonym inside the running control plane, which can compute
// it for any subject: treat a reference, and the Placeholder cut from it, as
// personal data.
func SubjectRef(tenantID, subject string) string {
	return std.subjectRef(tenantID, subject)
}

// KeyedDigest is a tenant-bound digest of value for one purpose (domain),
// under the same per-tenant key as SubjectRef. A tenant on the legacy scheme
// gets legacy(), the unkeyed digest its stored data already carries.
func KeyedDigest(tenantID, domain, value string, legacy func() string) string {
	return std.keyedDigest(tenantID, domain, value, legacy)
}

// Keyed reports whether the tenant's references are keyed.
func Keyed(tenantID string) bool { return !std.keyFor(tenantID).Legacy }

func (r *Registry) subjectRef(tenantID, subject string) string {
	return r.keyedDigest(tenantID, refDomain, subject, func() string { return LegacySubjectRef(tenantID, subject) })
}

func (r *Registry) keyedDigest(tenantID, domain, value string, legacy func() string) string {
	key := r.keyFor(tenantID)
	if key.Legacy {
		return legacy()
	}
	material := make([]byte, 0, len(domain)+len(tenantID)+1+len(value))
	material = append(append(append(append(material, domain...), tenantID...), 0), value...)
	return hex.EncodeToString(crypto.HMACSHA256(key.Secret, material))
}

// Placeholder is the string written back after subject erasure. It is the first
// 48 bits of the subject ref.
func Placeholder(ref string) string {
	if len(ref) > 12 {
		ref = ref[:12]
	}
	return erasedPrefix + ref
}

// IsPlaceholder reports whether s is an erasure placeholder.
func IsPlaceholder(s string) bool { return strings.HasPrefix(s, erasedPrefix) }
