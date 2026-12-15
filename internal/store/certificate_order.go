// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"errors"
	"strings"
)

// CertificateOrder selects a complete inventory order before the page limit.
// The empty order preserves both existing query plans and cursor formats.
type CertificateOrder string

// Match certificateDisplayName in the console. A subjectless workload shows
// its SPIFFE ID, then the first usable alternative name, then its record ID.
const certificateLabelKey = `lower(coalesce(
 nullif(btrim(subject, E' \t\n\r\f\013'), ''),
 (SELECT btrim(alt, E' \t\n\r\f\013') FROM unnest(sans) WITH ORDINALITY AS names(alt, pos)
   WHERE btrim(alt, E' \t\n\r\f\013') <> ''
   ORDER BY starts_with(btrim(alt, E' \t\n\r\f\013'), 'spiffe://') DESC, pos LIMIT 1),
 id::text)) COLLATE "C"`

func (o CertificateOrder) key() string {
	switch o {
	case "subject_asc", "subject_desc":
		return certificateLabelKey
	case "expires_asc":
		return "coalesce(not_after, 'infinity'::timestamptz)"
	case "expires_desc":
		return "coalesce(not_after, '-infinity'::timestamptz)"
	default:
		return ""
	}
}

// Valid reports whether the request names a supported ordering.
func (o CertificateOrder) Valid() bool { return o == "" || o.key() != "" }

// Only fixed SQL fragments are used. Both halves of the seek read the same
// snapshot under tenant RLS. UUID breaks ties, including unknown deadlines,
// which sort last in both directions. The cursor never carries subject data.
func (o CertificateOrder) pageSQL(first bool) (string, string, error) {
	key := o.key()
	if key == "" {
		return "", "", errors.New("unsupported certificate order")
	}
	cmp, direction := ">", " ASC"
	if strings.HasSuffix(string(o), "_desc") {
		cmp, direction = "<", " DESC"
	}
	by := key + direction + ", certificates.id" + direction
	if first {
		return "certificates.id > $2", by, nil
	}
	seek := "(" + key + ", certificates.id) " + cmp + " (SELECT " + key + ", certificates.id FROM certificates WHERE tenant_id = $1 AND certificates.id = $2)"
	return seek, by, nil
}
