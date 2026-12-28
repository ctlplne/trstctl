// SPDX-License-Identifier: BUSL-1.1

// Package receiver is what a service that receives a delegated call checks
// before it acts: that trstctl issued the credential, that every link of the
// delegation behind it holds, that the call is within its limits, that it has
// not ended and was not withdrawn. The command line and the API use it, so both
// answer alike.
package receiver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agentid/delegation"
	"trstctl.com/trstctl/internal/crypto"
)

// AudienceKind is the kind of the resource selector that names the services a
// delegation is for.
const AudienceKind = delegation.AudienceKind

// Input is one call: what the caller presented, what the receiving service
// pinned, and what it read from trstctl.
type Input struct {
	TenantID string
	// Credential is the presented X.509 credential.
	Credential []byte
	// IssuingCA is the tenant's agent issuing CA certificate, and Roots the
	// public keys of the people and services that delegations start from.
	IssuingCA []byte
	Roots     [][]byte
	// Chain is the credential's delegation records, root first.
	Chain [][]byte
	// Status and StatusSHA256 are trstctl's current word on the credential. A
	// status that could not be read is empty, and the call is refused.
	Status, StatusSHA256 string
	// Scope and Tool are what the call wants to do, Audience is the name this
	// service is known by, and Caller the agent ID that the connection proved.
	// Empty ones are not checked, except that a delegation that names
	// audiences is for those services alone.
	Scope, Tool, Audience, Caller string
	Now                           time.Time
}

// Answer is the decision. Names are the principals behind the call, from the
// one the delegation starts at to the agent.
type Answer struct {
	Allowed bool     `json:"allowed"`
	Reason  string   `json:"reason"`
	Names   []string `json:"behind_the_call,omitempty"`
	Agent   string   `json:"agent,omitempty"`
	Scopes  []string `json:"scopes,omitempty"`
	Tools   []string `json:"tools,omitempty"`
	// Audiences are the services the delegation is for; absent means it names
	// none.
	Audiences []string   `json:"audiences,omitempty"`
	EndsAt    *time.Time `json:"ends_at,omitempty"`
}

// Check decides one call. It reads nothing but its input.
func Check(in Input) Answer {
	answer, err := check(in)
	if err != nil {
		return Answer{Reason: err.Error()}
	}
	answer.Allowed, answer.Reason = true, "within the delegated limits"
	return answer
}

func check(in Input) (Answer, error) {
	var out Answer
	if len(in.IssuingCA) == 0 || len(in.Roots) == 0 {
		return out, errors.New("no issuing CA or no root key is pinned")
	}
	if err := crypto.VerifyLeafSignedByCA(in.Credential, in.IssuingCA); err != nil {
		return out, errors.New("the credential is not signed by the pinned issuing CA")
	}
	notBefore, notAfter, err := crypto.CertValidity(in.Credential)
	if err != nil {
		return out, errors.New("the credential cannot be read")
	}
	if in.Now.Before(notBefore) || !in.Now.Before(notAfter) {
		return out, errors.New("the credential has ended or has not started")
	}
	bound, err := delegation.ExtractBindingMaterial(in.Credential)
	if err != nil || len(bound.ChainHeadDigest) == 0 {
		return out, errors.New("the credential binds no delegation chain")
	}
	path, head, err := walk(in, bound.ChainHeadDigest)
	if err != nil {
		return out, err
	}
	grant := delegation.Normalize(head.Authority, nil)
	out.Names, out.Agent = path, head.DelegateID
	out.Scopes, out.Tools = grant.Scopes, grant.Tools
	for _, resource := range grant.Resources {
		if resource.Kind == AudienceKind {
			out.Audiences = append(out.Audiences, resource.Value)
		}
	}
	ends := notAfter.UTC()
	out.EndsAt = &ends
	switch {
	case in.Caller != "" && in.Caller != out.Agent:
		return out, fmt.Errorf("the credential was delegated to %q, not to the connected agent %q", out.Agent, in.Caller)
	case len(out.Audiences) > 0 && !slices.Contains(out.Audiences, in.Audience):
		return out, fmt.Errorf("the delegation is for %s, not for this service", strings.Join(out.Audiences, ", "))
	case len(out.Audiences) == 0 && in.Audience != "":
		return out, errors.New("the delegation names no audience, and this service asks for one")
	case in.Scope != "" && !slices.Contains(grant.Scopes, strings.ToLower(in.Scope)):
		return out, fmt.Errorf("the scope %q is not delegated", in.Scope)
	case in.Tool != "" && !slices.Contains(grant.Tools, strings.ToLower(in.Tool)):
		return out, fmt.Errorf("the tool %q is not delegated", in.Tool)
	case in.Status == "":
		return out, errors.New("the credential's status is not known, so it is not honored")
	case in.StatusSHA256 != crypto.SHA256Hex(in.Credential):
		return out, errors.New("the status is that of another credential")
	case in.Status != "active":
		return out, fmt.Errorf("the credential is %s in trstctl", in.Status)
	}
	return out, nil
}

// walk checks a root-first chain link by link and returns the principals from
// the root delegator to the last delegate, and the last record.
func walk(in Input, boundHead []byte) ([]string, delegation.Record, error) {
	var prev delegation.Record
	var prevDigest []byte
	var path []string
	if len(in.Chain) == 0 {
		return nil, prev, errors.New("the credential has no delegation chain")
	}
	now := in.Now.Unix()
	for i, raw := range in.Chain {
		hop := func(format string, args ...any) error {
			return fmt.Errorf("delegation hop %d: "+format, append([]any{i + 1}, args...)...)
		}
		var env delegation.RecordEnvelope
		if err := json.Unmarshal(raw, &env); err != nil {
			return nil, prev, hop("it cannot be read")
		}
		r := env.Record
		if r.TenantID != in.TenantID {
			return nil, prev, hop("it belongs to another organization")
		}
		if r.ValidateLinkage() != nil || (i == 0) != r.RootAnchor {
			return nil, prev, hop("it is not linked to its parent")
		}
		if r.Verify(crypto.PublicKey{DER: env.DelegatorPublicDER}, nil) != nil {
			return nil, prev, hop("its signature is not its delegator's")
		}
		if i == 0 {
			if !slices.ContainsFunc(in.Roots, func(root []byte) bool { return bytes.Equal(root, env.DelegatorPublicDER) }) {
				return nil, prev, hop("it does not start at a pinned root key")
			}
			path = append(path, r.DelegatorID)
		} else {
			if !bytes.Equal(r.ParentDigest, prevDigest) || r.DelegatorID != prev.DelegateID ||
				!bytes.Equal(prev.DelegateKeyThumbprint, delegation.DelegateKeyThumbprintOf(env.DelegatorPublicDER)) {
				return nil, prev, hop("it does not continue its parent")
			}
			if extra := delegation.Widening(r.Authority, prev.Authority, nil); extra != "" {
				return nil, prev, hop("it gives %s, which its parent does not hold", extra)
			}
			if delegation.DropsAudience(r.Authority, prev.Authority) {
				return nil, prev, hop("it leaves out the audience that its parent names")
			}
		}
		for _, window := range []delegation.Window{r.Validity, r.Authority.Validity} {
			// A bound of zero is no bound, as the signer reads it.
			if (window.NotBefore != 0 && now < window.NotBefore) || (window.NotAfter != 0 && now > window.NotAfter) {
				return nil, prev, hop("it has ended or has not started")
			}
		}
		digest, err := r.Digest(nil)
		if err != nil {
			return nil, prev, hop("it cannot be read")
		}
		prev, prevDigest = r, digest
		path = append(path, r.DelegateID)
	}
	if !bytes.Equal(prevDigest, boundHead) {
		return nil, prev, errors.New("the delegation chain is not the one the credential binds")
	}
	return path, prev, nil
}
