// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"context"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/store"
)

// noticePlaces bounds how many destinations one notice names.
const noticePlaces = 3

// WithCertificate adds to an alert's detail which certificate it is about. The addition
// is made where a notice is read or sent: the queued notice stays as it was written. It
// holds only what sight lets this reader see.
func WithCertificate(ctx context.Context, inventory *store.Store, a Alert, sight Sight) Alert {
	about := AboutCertificate(ctx, inventory, a, sight)
	separator := " "
	if composedLineByLine[a.Kind] {
		separator = "\n"
	}
	if about != "" {
		a.Detail = strings.TrimSpace(a.Detail + separator + about)
	}
	return a
}

// AboutCertificate says which certificate an alert is about: its names, where it is
// installed, the CA and the owner. It is "" for an alert about no single certificate of
// the inventory, and when the inventory cannot be read: the alert matters more.
func AboutCertificate(ctx context.Context, inventory *store.Store, a Alert, sight Sight) string {
	if inventory == nil || !sight.Certificates && !sight.Places && !sight.Owners || a.CertificateID == "" && a.CertificateFingerprint == "" && a.IdentityID == "" {
		return ""
	}
	found, ok, err := inventory.NoticeCertificate(ctx, a.TenantID, a.CertificateID, a.CertificateFingerprint, a.IdentityID)
	if err != nil || !ok {
		return ""
	}
	return certificateSentence(found, a, sight)
}

// certificateSentence words the facts. Names and the CA's name are text that whoever
// asked for the certificate, or signed it, chose: they are quoted as data.
func certificateSentence(c store.NoticeCertificate, a Alert, sight Sight) string {
	name := c.Subject
	if len(c.SANs) > 0 {
		name = CertificateName("", c.SANs)
	}
	var parts []string
	if name != "" && sight.Certificates {
		first, more, _ := strings.Cut(name, " and ")
		if strings.ContainsAny(first, " \"\\") || strings.ContainsFunc(first, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
			first = strconv.Quote(first)
		}
		if more != "" {
			first += " and " + more
		}
		parts = append(parts, "Certificate: "+first+".")
	}
	if places := c.Places; !sight.Places {
		// Where it is installed is not this reader's to see, not even that it is nowhere.
	} else if len(places) > 0 {
		text := strings.Join(places[:min(len(places), noticePlaces)], ", ")
		if more := len(places) - noticePlaces; more > 0 {
			text += " and " + strconv.Itoa(more) + " more"
		}
		parts = append(parts, "Installed on: "+flattenText(text)+".")
	} else {
		parts = append(parts, "Installed on: no destination that trstctl knows.")
	}
	if c.Issuer != "" && sight.Certificates {
		parts = append(parts, "CA: "+strconv.Quote(c.Issuer)+".")
	}
	owner := c.Owner
	if owner == "" {
		owner = a.OwnerName
	}
	if !sight.Owners {
		return strings.Join(parts, " ")
	}
	if owner != "" {
		parts = append(parts, "Owner: "+flattenText(owner)+".")
	} else {
		parts = append(parts, "No owner is recorded.")
	}
	return strings.Join(parts, " ")
}
