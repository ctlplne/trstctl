// SPDX-License-Identifier: BUSL-1.1

package policy

import (
	"context"

	"trstctl.com/trstctl/internal/crypto"
)

// RequestFacts is input.request: what a certificate request holds, so that a rule can speak of
// what is asked for. A fact that trstctl does not have is left out, and a rule that reads it
// does not match; owner.named is always present.
type RequestFacts struct {
	CommonName     string   `json:"common_name,omitempty"`
	DNSNames       []string `json:"dns_names,omitempty"`
	IPAddresses    []string `json:"ip_addresses,omitempty"`
	EmailAddresses []string `json:"email_addresses,omitempty"`
	URIs           []string `json:"uris,omitempty"`
	// LifetimeHours is the lifetime the certificate would get, rounded up to whole hours.
	LifetimeHours int               `json:"lifetime_hours,omitempty"`
	Key           *KeyFacts         `json:"key,omitempty"`
	Issuer        *IssuerFacts      `json:"issuer,omitempty"`
	Owner         OwnerFacts        `json:"owner"`
	Tags          []string          `json:"tags,omitempty"`
	Source        string            `json:"source,omitempty"`
	Requester     []string          `json:"requester_roles,omitempty"`
	Destination   *DestinationFacts `json:"destination,omitempty"`
}

// KeyFacts is the key of the request.
type KeyFacts struct {
	Algorithm string `json:"algorithm"`
	Bits      int    `json:"bits,omitempty"`
}

// IssuerFacts is the authority that would issue. Source is platform, private or external.
type IssuerFacts struct {
	Source string `json:"source,omitempty"`
	ID     string `json:"id,omitempty"`
	Name   string `json:"name,omitempty"`
}

// OwnerFacts is who answers for the certificate. Named is false when the request names nobody.
type OwnerFacts struct {
	Named         bool   `json:"named"`
	ID            string `json:"id,omitempty"`
	Name          string `json:"name,omitempty"`
	Kind          string `json:"kind,omitempty"`
	Team          string `json:"team,omitempty"`
	Environment   string `json:"environment,omitempty"`
	Service       string `json:"service,omitempty"`
	ApplicationID string `json:"application_id,omitempty"`
	BusinessUnit  string `json:"business_unit,omitempty"`
}

// DestinationFacts is where the certificate would be installed.
type DestinationFacts struct {
	Connector string `json:"connector,omitempty"`
	Target    string `json:"target,omitempty"`
}

type requestContextKey struct{}

// WithRequest carries what only the caller knows about a request (who asks, through which way,
// the names and key of a CSR in the call) to the decision input.
func WithRequest(ctx context.Context, facts RequestFacts) context.Context {
	return context.WithValue(ctx, requestContextKey{}, facts)
}

// RequestFrom returns the facts the callers above put on the context.
func RequestFrom(ctx context.Context) RequestFacts {
	facts, _ := ctx.Value(requestContextKey{}).(RequestFacts)
	return facts
}

// SetCSR puts the names and the key of a CSR into the facts.
func (f *RequestFacts) SetCSR(info crypto.CSRInfo) {
	f.CommonName, f.DNSNames, f.IPAddresses = info.CommonName, info.DNSNames, info.IPAddresses
	f.EmailAddresses, f.URIs = info.EmailAddresses, info.URIs
	f.Key = &KeyFacts{Algorithm: info.KeyAlgorithm, Bits: info.KeyBits}
}
