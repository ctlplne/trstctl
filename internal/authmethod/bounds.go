// SPDX-License-Identifier: BUSL-1.1

package authmethod

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/subjectmatch"
)

// An issuer and an audience say that a token is real and meant for this service.
// They do not say which of the issuer's workloads may use a method. Bounds do:
// BoundSubjects are patterns of which the token's subject must match one, and
// BoundClaims name claims that must each match one of their patterns.

// RejectionError is a refused credential whose signature was verified, with what
// an administrator needs to see which limit refused it. It never holds the
// credential. The caller of a login learns none of it.
type RejectionError struct {
	Issuer, Subject, Claim string
	Err                    error
}

func (e *RejectionError) Error() string { return e.Err.Error() }

// Unwrap keeps errors.Is working on the reason.
func (e *RejectionError) Unwrap() error { return e.Err }

var errOutOfBounds = errors.New("the token is outside the bounds of this login method")

// unmetBound returns the name of the first claim that the bounds refuse, or "".
func unmetBound(subjects []string, claims map[string][]string, subject string, token jwtClaimSet) string {
	if len(subjects) > 0 && !subjectmatch.Any(subjects, subject) {
		return "sub"
	}
	names := make([]string, 0, len(claims))
	for name := range claims {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if !slices.ContainsFunc(claimValues(token[name]), func(value string) bool { return subjectmatch.Any(claims[name], value) }) {
			return name
		}
	}
	return ""
}

// claimValues is what a claim says, as text: a string, the strings of a list, or
// the written form of a number or a boolean. A claim of another shape, or none,
// says nothing and so meets no bound.
func claimValues(raw json.RawMessage) []string {
	var one string
	if json.Unmarshal(raw, &one) == nil && len(raw) > 0 && raw[0] == '"' {
		return []string{one}
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		return many
	}
	var scalar any
	if json.Unmarshal(raw, &scalar) == nil {
		switch scalar.(type) {
		case bool, float64:
			return []string{string(raw)}
		}
	}
	return nil
}

// AudienceRule limits what the jobs of one subject may ask a token exchange for.
type AudienceRule struct {
	Subject   string   `json:"subject,omitempty"`
	Audiences []string `json:"audiences"`
}

// AudiencesAllowed reports whether the job principal may ask for every one of
// audiences under rules. No rules allow any audience. prefix is the method's
// principal prefix, which the rules' subjects are written without.
func AudiencesAllowed(rules []AudienceRule, prefix, principal string, audiences []string) (bool, string) {
	if len(rules) == 0 {
		return true, ""
	}
	subject := strings.TrimPrefix(principal, prefix)
	var given []string
	for _, rule := range rules {
		if rule.Subject == "" || subjectmatch.Any([]string{rule.Subject}, subject) {
			given = append(given, rule.Audiences...)
		}
	}
	for _, audience := range audiences {
		if !slices.Contains(given, audience) {
			return false, audience
		}
	}
	return true, ""
}
