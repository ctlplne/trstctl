// SPDX-License-Identifier: BUSL-1.1

package profile

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// What the approval of a rule protects. Empty is how rules were stored before they said it,
// and means the requests under the rule.
const (
	ApprovalCoversNames = "names"
	ApprovalCoversRule  = "rule"
)

const maxApprovalExceptions, maxExceptionNames = 100, 100

// ApprovalException lets one requester have certificates for some protected names without a
// second person. It is part of the protecting rule, so changing it is reviewed like any change.
type ApprovalException struct {
	// By is the requester as a refusal names it.
	By    string   `json:"by"`
	Names []string `json:"names"`
}

// AskedNames are the names one certificate would carry.
type AskedNames struct {
	DNS, IP, Email, URI []string
}

// AskedFromNames sorts names of any kind, as an identity or a certificate lists them.
func AskedFromNames(names ...string) AskedNames {
	var out AskedNames
	out.Add(names...)
	return out
}

// Add puts each name into its kind.
func (a *AskedNames) Add(names ...string) {
	for _, raw := range names {
		name := normalName(raw)
		if name == "" {
			continue
		}
		list := &a.DNS
		if _, err := netip.ParseAddr(name); err == nil {
			list = &a.IP
		} else if strings.Contains(raw, "://") || strings.HasPrefix(name, "urn:") {
			list, name = &a.URI, strings.TrimSpace(raw)
		} else if strings.Contains(name, "@") {
			list = &a.Email
		}
		if !slices.Contains(*list, name) {
			*list = append(*list, name)
		}
	}
}

// All lists every name.
func (a AskedNames) All() []string {
	return slices.Concat(a.DNS, a.IP, a.Email, a.URI)
}

// Within reports whether a certificate that carries held has every asked name already.
func (a AskedNames) Within(held AskedNames) bool {
	return len(a.All()) > 0 && subsetOf(a.DNS, held.DNS) && subsetOf(a.IP, held.IP) &&
		subsetOf(a.Email, held.Email) && subsetOf(a.URI, held.URI)
}

func normalName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// ProtectsNames reports a rule whose approval holds for the names it covers, whoever asks and
// whichever way or rule they choose.
func (p CertificateProfile) ProtectsNames() bool {
	return p.RequiresApproval && p.ApprovalCovers == ApprovalCoversNames
}

// LimitsNames reports a rule that says which names it is for. Only such a rule can protect
// them: the approval of one that is for every name would hold up every certificate of the
// organization, its automatic renewals too.
func (p CertificateProfile) LimitsNames() bool {
	if p.codeSigningOnly() {
		return len(p.AllowedSubjectNames) > 0
	}
	return p.hasSANPolicy()
}

// CoveredNames lists the asked names that are within the names of the rule. A code-signing
// rule covers the publisher names it lists.
func (p CertificateProfile) CoveredNames(a AskedNames) []string {
	if p.codeSigningOnly() {
		return slices.DeleteFunc(a.All(), func(name string) bool {
			return !slices.ContainsFunc(p.AllowedSubjectNames, func(s string) bool { return normalName(s) == name })
		})
	}
	var out []string
	for _, name := range a.DNS {
		if suffixAllowed(name, p.AllowedDNSSuffixes) || wildcardReaches(name, p.AllowedDNSSuffixes) {
			out = append(out, name)
		}
	}
	for _, name := range a.IP {
		if ok, err := ipAllowed(name, p.AllowedIPCIDRs); err == nil && ok {
			out = append(out, name)
		}
	}
	for _, name := range a.Email {
		if emailAllowed(name, p.AllowedEmailDomains) {
			out = append(out, name)
		}
	}
	for _, name := range a.URI {
		if uriPrefixAllowed(name, p.AllowedURIPrefixes) {
			out = append(out, name)
		}
	}
	return out
}

// wildcardReaches reports a wildcard that stands for a protected host name.
func wildcardReaches(name string, suffixes []string) bool {
	parent, wildcard := strings.CutPrefix(name, "*.")
	return wildcard && slices.ContainsFunc(suffixes, func(suffix string) bool {
		_, rest, found := strings.Cut(normalName(strings.TrimPrefix(suffix, ".")), ".")
		return found && rest == parent
	})
}

// unexcepted lists the covered names that by may not have without a second person.
func (p CertificateProfile) unexcepted(by string, covered []string) []string {
	return slices.DeleteFunc(slices.Clone(covered), func(name string) bool {
		return slices.ContainsFunc(p.ApprovalExceptions, func(e ApprovalException) bool {
			return e.By == by && slices.ContainsFunc(e.Names, func(n string) bool { return normalName(n) == name })
		})
	})
}

// NameAsk is one request as the name protection reads it.
type NameAsk struct {
	Names AskedNames
	// Rule is the rule the request goes under, empty for none.
	Rule string
	// By is the requester.
	By string
	// Renewal is the same certificate again: names that it has, under the same rule.
	Renewal bool
}

// NameVerdict says what the rules that protect names make of a request.
type NameVerdict struct {
	// Rule needs a second person for Name. Both are empty when no rule asks for one by name.
	Rule, Name string
	// Waived says that the chosen rule protects names and asks for nobody this time: the
	// request is a renewal, or an exception names the requester.
	Waived bool
}

// RequiresApproval applies the verdict to what the chosen rule says by itself.
func (v NameVerdict) RequiresApproval(chosen bool) bool {
	return v.Rule != "" || chosen && !v.Waived
}

// Reason says in a sentence why a second person is needed, and nothing when the verdict has none.
func (v NameVerdict) Reason() string {
	if v.Rule == "" {
		return ""
	}
	return "The rule “" + v.Rule + "” covers " + v.Name + ", so it needs a second person whichever rule or way is chosen."
}

// JudgeNames asks every rule that protects names about one request. rules are the active rules
// of the organization.
func JudgeNames(rules []CertificateProfile, ask NameAsk, now time.Time) NameVerdict {
	var out NameVerdict
	for _, rule := range rules {
		if !rule.ProtectsNames() || rule.EndedAt(now) {
			continue
		}
		covered := rule.CoveredNames(ask.Names)
		if len(covered) == 0 {
			continue
		}
		open := rule.unexcepted(ask.By, covered)
		if ask.Renewal || len(open) == 0 {
			out.Waived = out.Waived || rule.Name == ask.Rule
			continue
		}
		if out.Rule == "" || rule.Name == ask.Rule {
			out.Rule, out.Name = rule.Name, open[0]
		}
	}
	return out
}

func (p CertificateProfile) validateApprovalScope(id string) error {
	switch p.ApprovalCovers {
	case "", ApprovalCoversNames, ApprovalCoversRule:
	default:
		return fmt.Errorf("%s: approval_covers must be %q or %q", id, ApprovalCoversNames, ApprovalCoversRule)
	}
	if !p.RequiresApproval && (p.ApprovalCovers != "" || len(p.ApprovalExceptions) > 0) {
		return fmt.Errorf("%s: approval_covers and approval_exceptions belong to a rule with requires_approval", id)
	}
	if p.ApprovalCovers == ApprovalCoversNames && !p.LimitsNames() {
		return fmt.Errorf("%s: approval_covers %q needs the names that the rule is for: list DNS suffixes, addresses, email domains or URI prefixes, or choose %q", id, ApprovalCoversNames, ApprovalCoversRule)
	}
	if len(p.ApprovalExceptions) > 0 && p.ApprovalCovers != ApprovalCoversNames {
		return fmt.Errorf("%s: approval_exceptions belong to a rule whose approval_covers is %q", id, ApprovalCoversNames)
	}
	if len(p.ApprovalExceptions) > maxApprovalExceptions {
		return fmt.Errorf("%s approval_exceptions: at most %d", id, maxApprovalExceptions)
	}
	for i, e := range p.ApprovalExceptions {
		if strings.TrimSpace(e.By) == "" || len(e.Names) == 0 || len(e.Names) > maxExceptionNames ||
			slices.ContainsFunc(e.Names, func(n string) bool { return normalName(n) == "" }) {
			return fmt.Errorf("%s approval_exceptions[%d]: name one requester in by and 1 to %d names", id, i, maxExceptionNames)
		}
	}
	return nil
}

// NameProtectedError refuses a way that carries no approval for a name that a rule protects.
type NameProtectedError struct {
	Verdict NameVerdict
	// By is the requester as an exception in the rule would name it.
	By string
}

func (e *NameProtectedError) Error() string {
	out := e.Verdict.Reason() + " This way carries no approval: ask for the certificate on the request page"
	if e.By != "" {
		out += ", or add an exception for " + e.By + " to the rule"
	}
	return out + "."
}

// Unwrap keeps the refusal one of the approval refusals that every protocol answers.
func (e *NameProtectedError) Unwrap() error { return ErrApprovalRequired }

// OpenWays says in sentences which other rules and ways give the names of a rule without a
// second person. It is empty for a rule without approval and for one that protects its names.
func OpenWays(rules []CertificateProfile, name string, now time.Time) []string {
	i := slices.IndexFunc(rules, func(r CertificateProfile) bool { return r.Name == name })
	if i < 0 || !rules[i].RequiresApproval || rules[i].ProtectsNames() || rules[i].EndedAt(now) {
		return nil
	}
	if !rules[i].LimitsNames() {
		return []string{"This rule is for every name, so its approval holds only for requests under it. List the names that it is for to protect them everywhere."}
	}
	var out []string
	for _, other := range rules {
		if other.Name == name || other.RequiresApproval || other.EndedAt(now) || !namesOverlap(rules[i], other) {
			continue
		}
		ways := "the console, the command line and the API"
		if len(other.AllowedProtocols) > 0 {
			ways = strings.Join(other.AllowedProtocols, ", ")
		} else {
			ways += ", and ACME, EST, SCEP and CMP where they use it"
		}
		out = append(out, "The rule “"+other.Name+"” gives the same names to one person alone, through "+ways+".")
	}
	return append(out, "A certificate asked for directly from an external CA, naming no rule, needs no second person either.")
}

// namesOverlap reports whether some name is within both rules. When in doubt it answers yes.
func namesOverlap(a, b CertificateProfile) bool {
	if a.codeSigningOnly() || b.codeSigningOnly() {
		return a.codeSigningOnly() == b.codeSigningOnly()
	}
	if !a.hasSANPolicy() || !b.hasSANPolicy() {
		return true
	}
	within := func(x, y CertificateProfile) bool {
		return slices.ContainsFunc(x.AllowedDNSSuffixes, func(s string) bool { return suffixAllowed(s, y.AllowedDNSSuffixes) }) ||
			slices.ContainsFunc(x.AllowedEmailDomains, func(s string) bool { return suffixAllowed(s, y.AllowedEmailDomains) }) ||
			slices.ContainsFunc(x.AllowedURIPrefixes, func(s string) bool { return uriPrefixAllowed(s, y.AllowedURIPrefixes) }) ||
			slices.ContainsFunc(x.AllowedIPCIDRs, func(s string) bool { return cidrWithin(s, y.AllowedIPCIDRs) })
	}
	return within(a, b) || within(b, a)
}
