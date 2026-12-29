// SPDX-License-Identifier: BUSL-1.1

// Package approvalauthority is the independent authority that approves each
// privileged signature: it reads the content to be signed, holds it to a rule
// file a PKI administrator writes, keeps a signed log of every decision, and
// answers the control plane over mutually pinned TLS. It runs on its own host
// with the signer's authorization secret.
package approvalauthority

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"trstctl.com/trstctl/internal/crypto"
)

// The two modes of a rule file.
const (
	ModeEnforce = "enforce"
	ModeWatch   = "watch"
)

// Rules is the rule file.
type Rules struct {
	Version int    `yaml:"version"`
	Mode    string `yaml:"mode"`
	// ReviewedBy is the person who checked the file. Enforcing needs one.
	ReviewedBy string     `yaml:"reviewed_by"`
	FirstStart FirstStart `yaml:"first_start,omitempty"`
	Rules      []Rule     `yaml:"rules"`
}

// FirstStart lets a new installation create its own CA certificates: once per
// listed key, self-signed only, until the given time.
type FirstStart struct {
	Until time.Time `yaml:"until,omitempty"`
	Keys  []string  `yaml:"self_signed_ca_keys,omitempty"`
}

// Rule allows one kind of signature with the listed keys.
type Rule struct {
	Name  string   `yaml:"name"`
	Allow string   `yaml:"allow"`
	Keys  []string `yaml:"keys"`

	DNS           []string `yaml:"dns,omitempty"`
	IPs           []string `yaml:"ips,omitempty"`
	URIs          []string `yaml:"uris,omitempty"`
	Emails        []string `yaml:"emails,omitempty"`
	CommonNames   []string `yaml:"common_names,omitempty"`
	Organizations []string `yaml:"organizations,omitempty"`
	Wildcards     bool     `yaml:"wildcard_certificates,omitempty"`
	Usages        []string `yaml:"usages,omitempty"`
	Extensions    []string `yaml:"extensions,omitempty"`
	Attributes    []string `yaml:"subject_attributes,omitempty"`
	Principals    []string `yaml:"principals,omitempty"`
	SSHTypes      []string `yaml:"ssh_types,omitempty"`
	Subjects      []string `yaml:"subjects,omitempty"`
	Audiences     []string `yaml:"audiences,omitempty"`
	Claims        []string `yaml:"claims,omitempty"`

	MaxLifetime Duration `yaml:"max_lifetime,omitempty"`
	PerHour     int      `yaml:"per_hour,omitempty"`
}

// Duration is a duration written as "90d", "2160h" or "15m".
type Duration time.Duration

// UnmarshalYAML reads a duration.
func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	text := strings.TrimSpace(node.Value)
	if days, ok := strings.CutSuffix(text, "d"); ok {
		var n int
		if _, err := fmt.Sscanf(days, "%d", &n); err != nil || fmt.Sprint(n) != days {
			return fmt.Errorf("line %d: %q is not a number of days", node.Line, node.Value)
		}
		*d = Duration(time.Duration(n) * 24 * time.Hour)
		return nil
	}
	parsed, err := time.ParseDuration(text)
	if err != nil {
		return fmt.Errorf("line %d: %q is not a duration such as 90d or 720h", node.Line, node.Value)
	}
	*d = Duration(parsed)
	return nil
}

// MarshalYAML writes a duration as days when it is a whole number of them.
func (d Duration) MarshalYAML() (any, error) {
	if value := time.Duration(d); value != 0 && value%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", value/(24*time.Hour)), nil
	}
	return time.Duration(d).String(), nil
}

// ruleFields says which fields each kind of rule reads, beyond name, allow, keys
// and per_hour, and which of them it cannot do without.
var ruleFields = map[crypto.SignedKind]struct{ allowed, required []string }{
	crypto.SignedCertificate: {
		allowed:  []string{"dns", "ips", "uris", "emails", "common_names", "organizations", "wildcard_certificates", "usages", "extensions", "subject_attributes", "max_lifetime"},
		required: []string{"max_lifetime"},
	},
	crypto.SignedRevocationList:    {allowed: []string{"max_lifetime"}, required: []string{"max_lifetime"}},
	crypto.SignedStatusAnswer:      {allowed: []string{"max_lifetime"}, required: []string{"max_lifetime"}},
	crypto.SignedStatusResponder:   {allowed: []string{"max_lifetime"}, required: []string{"max_lifetime"}},
	crypto.SignedSSHCertificate:    {allowed: []string{"principals", "ssh_types", "max_lifetime"}, required: []string{"principals", "max_lifetime"}},
	crypto.SignedSSHRevocationList: {},
	crypto.SignedIdentityToken:     {allowed: []string{"subjects", "audiences", "claims", "max_lifetime"}, required: []string{"subjects", "max_lifetime"}},
	crypto.SignedCodeSignature:     {},
}

func (r Rule) set() []string {
	present := map[string]bool{
		"dns": len(r.DNS) > 0, "ips": len(r.IPs) > 0, "uris": len(r.URIs) > 0, "emails": len(r.Emails) > 0,
		"common_names": len(r.CommonNames) > 0, "organizations": len(r.Organizations) > 0, "wildcard_certificates": r.Wildcards,
		"usages": len(r.Usages) > 0, "extensions": len(r.Extensions) > 0, "principals": len(r.Principals) > 0,
		"ssh_types": len(r.SSHTypes) > 0, "subjects": len(r.Subjects) > 0, "audiences": len(r.Audiences) > 0,
		"subject_attributes": len(r.Attributes) > 0, "claims": len(r.Claims) > 0, "max_lifetime": r.MaxLifetime > 0,
	}
	var out []string
	for field, ok := range present {
		if ok {
			out = append(out, field)
		}
	}
	slices.Sort(out)
	return out
}

// ParseRules reads and checks a rule file. An unknown field is an error, so a
// misspelled limit cannot silently allow more than was meant.
func ParseRules(data []byte) (Rules, error) {
	var rules Rules
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&rules); err != nil {
		return Rules{}, fmt.Errorf("the rule file does not read: %w", err)
	}
	if err := decoder.Decode(new(Rules)); !errors.Is(err, io.EOF) {
		return Rules{}, errors.New("the rule file holds more than one document")
	}
	return rules, rules.Validate()
}

// Validate reports rules that cannot be enforced as written.
func (r Rules) Validate() error {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	if r.Version != 1 {
		add("version must be 1")
	}
	switch {
	case r.Mode != ModeEnforce && r.Mode != ModeWatch:
		add("mode must be enforce or watch")
	case r.Mode == ModeEnforce && strings.TrimSpace(r.ReviewedBy) == "":
		add("mode enforce needs reviewed_by: the person who checked these rules")
	}
	if len(r.FirstStart.Keys) > 0 && r.FirstStart.Until.IsZero() {
		add("first_start needs until: the time after which it no longer applies")
	}
	seen := map[string]bool{}
	for i, rule := range r.Rules {
		label := fmt.Sprintf("rule %d (%q)", i+1, rule.Name)
		if rule.Name == "" || seen[rule.Name] {
			add("%s needs a name of its own", label)
		}
		seen[rule.Name] = true
		kind := crypto.SignedKind(rule.Allow)
		if kind == crypto.SignedCACertificate || kind == crypto.SignedKeyDestruction {
			add("%s: %s cannot be allowed by a rule; a person approves each one with \"trstctl-authority approve\"", label, kind)
			continue
		}
		fields, ok := ruleFields[kind]
		if !ok {
			add("%s: allow must be one of %s", label, strings.Join(ruleKinds(), ", "))
			continue
		}
		if len(rule.Keys) == 0 {
			add("%s names no keys", label)
		}
		for _, key := range rule.Keys {
			if key == "" || strings.Contains(strings.TrimSuffix(key, "*"), "*") {
				add("%s: %q is not a key name or a name ending in *", label, key)
			}
			if kind == crypto.SignedCodeSignature && strings.Contains(key, "*") {
				add("%s: a code signing rule names each key exactly, because the authority cannot read what is signed", label)
			}
		}
		set := rule.set()
		for _, field := range set {
			if !slices.Contains(fields.allowed, field) {
				add("%s: %s has no meaning for %s", label, field, kind)
			}
		}
		for _, field := range fields.required {
			if !slices.Contains(set, field) {
				add("%s needs %s", label, field)
			}
		}
		if kind == crypto.SignedCertificate && len(rule.DNS)+len(rule.IPs)+len(rule.URIs)+len(rule.Emails)+len(rule.CommonNames) == 0 {
			add("%s allows no name: give dns, ips, uris, emails or common_names", label)
		}
		for _, name := range rule.DNS {
			base := strings.TrimPrefix(name, "*.")
			if base == "" || strings.ContainsAny(base, "*/ \t") || strings.HasPrefix(base, ".") || strings.HasSuffix(base, ".") {
				add("%s: %q is not a DNS name or a \"*.suffix\" pattern", label, name)
			}
		}
		for _, cidr := range rule.IPs {
			if _, _, err := net.ParseCIDR(cidr); err != nil {
				add("%s: %q is not an address range such as 10.0.0.0/8", label, cidr)
			}
		}
		if rule.PerHour < 0 {
			add("%s: per_hour cannot be negative", label)
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

func ruleKinds() []string {
	var out []string
	for kind := range ruleFields {
		out = append(out, string(kind))
	}
	slices.Sort(out)
	return out
}

// matches reports value against patterns that are exact or end in "*".
func matches(patterns []string, value string) bool {
	return slices.ContainsFunc(patterns, func(pattern string) bool {
		if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
			return strings.HasPrefix(value, prefix)
		}
		return pattern == value
	})
}

func dnsAllowed(patterns []string, name string) bool {
	name = strings.ToLower(name)
	return slices.ContainsFunc(patterns, func(pattern string) bool {
		pattern = strings.ToLower(pattern)
		if suffix, ok := strings.CutPrefix(pattern, "*"); ok {
			return strings.HasSuffix(name, suffix) && len(name) > len(suffix)
		}
		return name == pattern
	})
}

func ipAllowed(ranges []string, address string) bool {
	ip := net.ParseIP(address)
	return ip != nil && slices.ContainsFunc(ranges, func(cidr string) bool {
		_, network, err := net.ParseCIDR(cidr)
		return err == nil && network.Contains(ip)
	})
}

// uriAllowed matches a prefix on whole path segments, and refuses a path that
// steps out of the prefix it starts with.
func uriAllowed(prefixes []string, uri string) bool {
	if strings.Contains(uri, "..") || strings.Contains(strings.ToLower(uri), "%2e") {
		return false
	}
	return slices.ContainsFunc(prefixes, func(prefix string) bool {
		if !strings.HasPrefix(uri, prefix) {
			return false
		}
		rest := uri[len(prefix):]
		return rest == "" || strings.HasSuffix(prefix, "/") || rest[0] == '/'
	})
}

func emailAllowed(patterns []string, address string) bool {
	_, domain, ok := strings.Cut(address, "@")
	return ok && slices.ContainsFunc(patterns, func(pattern string) bool {
		if strings.Contains(pattern, "@") {
			return strings.EqualFold(pattern, address)
		}
		return strings.EqualFold(pattern, domain)
	})
}

// check reports why the rule does not allow content, or "".
func (r Rule) check(content crypto.SignContent) string {
	if !matches(r.Keys, content.Key) {
		return fmt.Sprintf("key %s is not one of its keys", content.Key)
	}
	if r.MaxLifetime > 0 && content.Lifetime > time.Duration(r.MaxLifetime) {
		return fmt.Sprintf("it would be valid for %s, longer than %s", content.Lifetime, time.Duration(r.MaxLifetime))
	}
	switch content.Kind {
	case crypto.SignedCertificate:
		return r.checkCertificate(content)
	case crypto.SignedSSHCertificate:
		return r.checkSSH(content)
	case crypto.SignedIdentityToken:
		return r.checkToken(content)
	}
	return ""
}

func (r Rule) checkCertificate(content crypto.SignContent) string {
	sans := len(content.DNSNames) + len(content.IPs) + len(content.URIs) + len(content.Emails)
	if sans == 0 && len(content.CommonNames) == 0 {
		return "the certificate names nobody"
	}
	for _, name := range content.DNSNames {
		// "f*.example.com" is a wildcard to some verifiers, too.
		if strings.Contains(name, "*") && !r.Wildcards {
			return fmt.Sprintf("%s is a wildcard name, which needs wildcard_certificates: true", name)
		}
		if !dnsAllowed(r.DNS, name) {
			return fmt.Sprintf("DNS name %s is not allowed", name)
		}
	}
	for _, address := range content.IPs {
		if !ipAllowed(r.IPs, address) {
			return fmt.Sprintf("IP address %s is not allowed", address)
		}
	}
	for _, uri := range content.URIs {
		if !uriAllowed(r.URIs, uri) {
			return fmt.Sprintf("URI %s is not allowed", uri)
		}
	}
	for _, address := range content.Emails {
		if !emailAllowed(r.Emails, address) {
			return fmt.Sprintf("email address %s is not allowed", address)
		}
	}
	// A common name can be read as a host or a user name, so it is held to the
	// rule unless the certificate already states it as an alternative name.
	for _, name := range content.CommonNames {
		alternative := slices.Contains(content.DNSNames, name) || slices.Contains(content.IPs, name) || slices.Contains(content.Emails, name)
		if !alternative && !dnsAllowed(r.DNS, name) && !matches(r.CommonNames, name) {
			return fmt.Sprintf("common name %s is not allowed", name)
		}
		if strings.Contains(name, "*") && !r.Wildcards {
			return fmt.Sprintf("common name %s is a wildcard name, which needs wildcard_certificates: true", name)
		}
	}
	for _, name := range content.Organizations {
		if !matches(r.Organizations, name) {
			return fmt.Sprintf("organization name %s is not allowed", name)
		}
	}
	usages := r.Usages
	if len(usages) == 0 {
		usages = []string{"server", "client"}
	}
	for _, usage := range content.Usages {
		if !slices.Contains(usages, usage) {
			return fmt.Sprintf("usage %s is not allowed", usage)
		}
	}
	for _, extension := range content.Extensions {
		if !slices.Contains(r.Extensions, extension) {
			return fmt.Sprintf("extension %s cannot be read and is not listed in extensions", extension)
		}
	}
	for _, attribute := range content.Attributes {
		if !slices.Contains(r.Attributes, attribute) {
			return fmt.Sprintf("the subject holds attribute %s, which is not listed in subject_attributes", attribute)
		}
	}
	return ""
}

func (r Rule) checkSSH(content crypto.SignContent) string {
	types := r.SSHTypes
	if len(types) == 0 {
		types = []string{"user", "host"}
	}
	if !slices.Contains(types, content.SSHType) {
		return fmt.Sprintf("%s certificates are not allowed", content.SSHType)
	}
	if len(content.Principals) == 0 {
		return "a certificate without principals is good for every account"
	}
	for _, principal := range content.Principals {
		if !matches(r.Principals, principal) {
			return fmt.Sprintf("principal %s is not allowed", principal)
		}
	}
	return ""
}

func (r Rule) checkToken(content crypto.SignContent) string {
	if !matches(r.Subjects, content.TokenSubject) {
		return fmt.Sprintf("subject %s is not allowed", content.TokenSubject)
	}
	for _, claim := range content.Claims {
		if !slices.Contains(r.Claims, claim) {
			return fmt.Sprintf("claim %s is not listed in claims", claim)
		}
	}
	if len(r.Audiences) == 0 {
		return ""
	}
	if len(content.Audiences) == 0 {
		return "the token names no audience"
	}
	for _, audience := range content.Audiences {
		if !matches(r.Audiences, audience) {
			return fmt.Sprintf("audience %s is not allowed", audience)
		}
	}
	return ""
}
