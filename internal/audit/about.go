// SPDX-License-Identifier: BUSL-1.1

package audit

import (
	"errors"
	"sort"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
)

// MaxListedAboutIdentifiers is how many resolved identifiers a statement lists
// by name. A larger set is stated by its count and digest, so a signed bundle
// stays small however many certificates a name has.
const MaxListedAboutIdentifiers = 100

// AboutRule is the rule a reader applies to check an "about" selection.
const AboutRule = "A record is selected when its type, data or actor text contains, ignoring case, the name or one of the identifiers."

// About states a selection of the records about one thing: what was asked and
// the identifiers it was resolved to. The signed bundle carries it, so a reader
// can check that the records follow the rule and that nothing was resolved
// that the statement does not name.
type About struct {
	Asked string `json:"asked"`
	// Matched is what the asked text turned out to be: name, identity,
	// certificate, serial or fingerprint; none when nothing by that text is known.
	Matched string `json:"matched"`
	Rule    string `json:"rule"`
	// Name is the text records are matched on when a name was asked.
	Name string `json:"name,omitempty"`
	// Identifiers are the identity IDs, certificate IDs, fingerprints, serials
	// and target IDs the text resolved to, lower case and sorted. They are
	// listed only up to MaxListedAboutIdentifiers.
	Identifiers       []string `json:"identifiers,omitempty"`
	IdentifierCount   int      `json:"identifier_count"`
	IdentifiersDigest string   `json:"identifiers_digest"`
	// Cut names the kinds of object (identities, certificates, targets) of
	// which more exist than the selection resolves; the oldest are left out.
	Cut []string `json:"cut,omitempty"`
	// Note says in words what a reader needs to know: that nothing is known by
	// the asked text, or what was left out.
	Note string `json:"note,omitempty"`

	terms []string
}

// NewAbout builds the statement for a selection and the terms the records are
// matched on. identifiers may hold duplicates and mixed case.
func NewAbout(asked, matched, name string, identifiers, cut []string) *About {
	set := make(map[string]struct{}, len(identifiers))
	for _, id := range identifiers {
		if id = strings.ToLower(strings.TrimSpace(id)); id != "" {
			set[id] = struct{}{}
		}
	}
	ids := make([]string, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	a := &About{
		Asked: asked, Matched: matched, Rule: AboutRule, Name: strings.TrimSpace(name),
		IdentifierCount: len(ids), IdentifiersDigest: aboutDigest(ids), Cut: cut,
	}
	if len(ids) <= MaxListedAboutIdentifiers {
		a.Identifiers = ids
	}
	a.terms = ids
	if a.Name != "" {
		a.terms = append(append([]string(nil), ids...), strings.ToLower(a.Name))
	}
	return a
}

// Found reports whether the asked text resolved to anything.
func (a *About) Found() bool { return a != nil && len(a.terms) > 0 }

func aboutDigest(sorted []string) string {
	return crypto.SHA256Hex([]byte(strings.Join(sorted, "\n")))
}

// mentionedIn reports whether the record text mentions a term. A selection
// that resolved to nothing selects nothing.
func (a *About) mentionedIn(text mentionText) bool {
	for _, term := range a.terms {
		if text.mentionsLowered(term) {
			return true
		}
	}
	return false
}

// Check confirms that a statement read from a bundle is consistent with
// itself: the listed identifiers are the counted ones and have the digest.
func (a *About) Check() error {
	if a == nil {
		return nil
	}
	if a.Identifiers == nil {
		return nil
	}
	if len(a.Identifiers) != a.IdentifierCount || !sort.StringsAreSorted(a.Identifiers) ||
		aboutDigest(a.Identifiers) != a.IdentifiersDigest {
		return errors.New("audit: bundle selection does not match its identifier digest")
	}
	return nil
}
