// SPDX-License-Identifier: BUSL-1.1

package approvalauthority

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/profile"
)

const draftLifetime = 90 * 24 * time.Hour

var draftUsages = map[string]string{
	"serverAuth": "server", "clientAuth": "client", "emailProtection": "email",
	"codeSigning": "code_signing", "timeStamping": "timestamping",
}

// DraftRules writes a rule file from the control plane's certificate rules, as
// "trstctl-cli profiles list" prints them. The result watches and is reviewed by
// nobody: a person reads it, completes it and sets mode and reviewed_by.
func DraftRules(listed []byte, now time.Time) (string, error) {
	var list struct {
		Items []struct {
			Name  string          `json:"name"`
			Ended bool            `json:"ended"`
			Spec  json.RawMessage `json:"spec"`
		} `json:"items"`
	}
	if err := json.Unmarshal(listed, &list); err != nil || len(list.Items) == 0 {
		return "", errors.New("no certificate rules found: give the output of \"trstctl-cli profiles list\"")
	}
	base, err := ParseRules([]byte(StarterRules(now)))
	if err != nil {
		return "", err
	}
	var notes []string
	for _, item := range list.Items {
		var spec profile.CertificateProfile
		if err := json.Unmarshal(item.Spec, &spec); err != nil {
			return "", fmt.Errorf("certificate rule %q does not read: %w", item.Name, err)
		}
		if item.Ended {
			continue
		}
		if spec.UpstreamExternalCA != "" {
			notes = append(notes, item.Name+": issued by an external CA, which this authority does not approve")
			continue
		}
		rule := Rule{
			Name: "certificates of " + item.Name, Allow: string(crypto.SignedCertificate), Keys: []string{"issuing-ca"},
			IPs: spec.AllowedIPCIDRs, URIs: spec.AllowedURIPrefixes, Emails: spec.AllowedEmailDomains,
			Wildcards: spec.AllowWildcards, MaxLifetime: Duration(spec.MaxValidity), PerHour: 100,
		}
		for _, suffix := range spec.AllowedDNSSuffixes {
			suffix = strings.TrimPrefix(strings.TrimPrefix(suffix, "*"), ".")
			rule.DNS = append(rule.DNS, suffix, "*."+suffix)
		}
		for _, usage := range spec.EffectiveEKUs() {
			if name, ok := draftUsages[usage]; ok {
				rule.Usages = append(rule.Usages, name)
			} else {
				rule.Usages = append(rule.Usages, usage)
			}
		}
		if rule.MaxLifetime == 0 {
			rule.MaxLifetime = Duration(draftLifetime)
			notes = append(notes, item.Name+": the certificate rule has no longest validity; 90 days is written here")
		}
		if spec.ManagedCAID != "" {
			notes = append(notes, item.Name+": it issues from a CA of the hierarchy; replace issuing-ca with that CA's signer key name")
		}
		if len(rule.DNS)+len(rule.IPs)+len(rule.URIs)+len(rule.Emails) == 0 {
			notes = append(notes, item.Name+": the certificate rule allows any name, so no rule is written; add one with the names you mean")
			continue
		}
		if !slices.ContainsFunc(base.Rules, func(r Rule) bool { return r.Name == rule.Name }) {
			base.Rules = append(base.Rules, rule)
		}
	}
	body, err := yaml.Marshal(base)
	if err != nil {
		return "", err
	}
	header := "# Drafted from the certificate rules. Read every line, then set mode: enforce and reviewed_by.\n"
	for _, note := range notes {
		header += "# TO CHECK: " + strings.ReplaceAll(note, "\n", " ") + "\n"
	}
	if _, err := ParseRules(body); err != nil {
		return "", fmt.Errorf("the drafted rules do not hold together: %w", err)
	}
	return header + string(body), nil
}
