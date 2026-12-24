// SPDX-License-Identifier: BUSL-1.1

package acme

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/protocols/ari"
)

// AccountUpdateRequest distinguishes omitted contact information from an explicit
// empty list. Only deactivation may change account status (RFC 8555 §7.3.2).
type AccountUpdateRequest struct {
	Contact    *[]string
	Deactivate bool
}

var ErrInvalidAccountContact = errors.New("acme: invalid account contact")

func validateAccountContacts(contacts []string) error {
	if len(contacts) > 10 {
		return fmt.Errorf("%w: at most ten contacts are allowed", ErrInvalidAccountContact)
	}
	for _, contact := range contacts {
		if len(contact) == 0 || len(contact) > 254 {
			return fmt.Errorf("%w: contact length is outside the supported range", ErrInvalidAccountContact)
		}
		u, err := url.Parse(contact)
		if err != nil || u.Scheme != "mailto" || u.Opaque == "" || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("%w: only mailto addresses are supported", ErrInvalidAccountContact)
		}
		address, err := url.PathUnescape(u.Opaque)
		if err != nil || strings.ContainsAny(address, "\r\n") {
			return fmt.Errorf("%w: contact address is invalid", ErrInvalidAccountContact)
		}
		parsed, err := mail.ParseAddress(address)
		if err != nil || parsed.Address != address {
			return fmt.Errorf("%w: contact address is invalid", ErrInvalidAccountContact)
		}
	}
	return nil
}

// ParseAccountUpdateRequest parses the exact account-resource mutation payload.
// Unknown/server-owned fields are ignored. Null is not an empty contact list;
// malformed input must never accidentally clear an operator's contacts.
func ParseAccountUpdateRequest(payload []byte) (AccountUpdateRequest, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(payload, &raw); err != nil || raw == nil {
		return AccountUpdateRequest{}, fmt.Errorf("acme: account update must be a JSON object")
	}
	var out AccountUpdateRequest
	if contact, present := raw["contact"]; present {
		var contacts []string
		if err := json.Unmarshal(contact, &contacts); err != nil || contacts == nil {
			return AccountUpdateRequest{}, fmt.Errorf("acme: contact must be an array of strings")
		}
		// encoding/json otherwise accepts null elements as empty strings.
		var elements []json.RawMessage
		if err := json.Unmarshal(contact, &elements); err != nil {
			return AccountUpdateRequest{}, err
		}
		for _, element := range elements {
			if bytes.Equal(bytes.TrimSpace(element), []byte("null")) {
				return AccountUpdateRequest{}, fmt.Errorf("acme: contact cannot contain null")
			}
		}
		if err := validateAccountContacts(contacts); err != nil {
			return AccountUpdateRequest{}, err
		}
		out.Contact = &contacts
	}
	// RFC 8555 requires ignoring updates to other status values. They cannot
	// reactivate an account: authentication rejects an inactive account first.
	var status string
	if value, present := raw["status"]; present {
		if err := json.Unmarshal(value, &status); err != nil {
			return AccountUpdateRequest{}, fmt.Errorf("acme: status must be a string")
		}
		out.Deactivate = status == statusDeactivated
	}
	return out, nil
}

// Identifier is a single ACME order identifier (RFC 8555 §7.1.4). This server
// issues for DNS identifiers only.
type Identifier struct {
	Type  string
	Value string
}

// OrderRequest is the decoded, validated body of a newOrder request
// (RFC 8555 §7.4).
type OrderRequest struct {
	Identifiers []Identifier
	Replaces    string // ARI (RFC 9773): the certificate identifier this order renews
	// Profile is the draft-ietf-acme-profiles profile the client asks for
	// (A56). Empty means the server chooses.
	Profile string
	// NotAfter is the end of validity the client asks for (RFC 8555 section
	// 7.4); zero means it names none. The profile caps it.
	NotAfter time.Time
}

const maxOrderIdentifiers = 100

// ParseOrderRequest decodes and validates a newOrder payload. It is the single
// parser the newOrder handler uses, exported so it can be fuzzed against the
// exact production code path. It fails closed: a malformed body, no identifiers,
// a non-DNS identifier type, an empty identifier value, or an invalid ARI
// `replaces` is rejected rather than turned into a half-understood order. Unknown
// JSON fields are tolerated (RFC 8555 permits notBefore/notAfter and forward-
// compatible extensions).
func ParseOrderRequest(payload []byte) (OrderRequest, error) {
	var raw struct {
		Identifiers []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"identifiers"`
		Replaces string `json:"replaces"`
		Profile  string `json:"profile"`
		NotAfter string `json:"notAfter"`
	}
	if err := json.Unmarshal(payload, &raw); err != nil {
		return OrderRequest{}, fmt.Errorf("acme: malformed newOrder: %w", err)
	}
	if strings.ContainsAny(raw.Profile, "\r\n\t") || len(raw.Profile) > 128 {
		return OrderRequest{}, fmt.Errorf("acme: profile is not a valid profile name")
	}
	if len(raw.Identifiers) == 0 {
		return OrderRequest{}, fmt.Errorf("acme: newOrder requests no identifiers")
	}
	if len(raw.Identifiers) > maxOrderIdentifiers {
		return OrderRequest{}, fmt.Errorf("acme: newOrder accepts at most %d identifiers", maxOrderIdentifiers)
	}
	out := OrderRequest{Replaces: raw.Replaces, Profile: strings.TrimSpace(raw.Profile)}
	if raw.NotAfter != "" {
		notAfter, err := time.Parse(time.RFC3339, raw.NotAfter)
		if err != nil {
			return OrderRequest{}, fmt.Errorf("acme: notAfter is not an RFC 3339 time")
		}
		out.NotAfter = notAfter.UTC()
	}
	seen := make(map[string]bool, len(raw.Identifiers))
	for i, id := range raw.Identifiers {
		if id.Type != IdentifierDNS && id.Type != IdentifierEmail {
			return OrderRequest{}, fmt.Errorf("acme: identifier %d has unsupported type %q (dns or email)", i, id.Type)
		}
		if id.Value == "" {
			return OrderRequest{}, fmt.Errorf("acme: identifier %d has empty value", i)
		}
		var canonical string
		if id.Type == IdentifierDNS {
			if len(id.Value) > 253 {
				return OrderRequest{}, fmt.Errorf("acme: identifier %d is too long", i)
			}
			canonical = strings.ToLower(strings.TrimSuffix(id.Value, "."))
			if !validDNSIdentifier(canonical) {
				return OrderRequest{}, fmt.Errorf("acme: identifier %d is not a valid DNS name", i)
			}
		} else {
			var err error
			canonical, err = NormalizeEmailIdentifier(id.Value)
			if err != nil {
				return OrderRequest{}, fmt.Errorf("acme: identifier %d: %w", i, err)
			}
		}
		key := id.Type + "|" + canonical
		if seen[key] {
			return OrderRequest{}, fmt.Errorf("acme: identifier %d repeats an earlier identifier", i)
		}
		seen[key] = true
		out.Identifiers = append(out.Identifiers, Identifier{Type: id.Type, Value: id.Value})
	}
	if raw.Replaces != "" && !ari.ValidCertID(raw.Replaces) {
		return OrderRequest{}, fmt.Errorf("acme: replaces is not a valid certificate identifier")
	}
	return out, nil
}

// validDNSIdentifier reports whether name is a hostname with an optional single
// leading "*." label: dot-separated labels of 1-63 letters, digits, hyphens or
// underscores (no leading or trailing hyphen), at most 253 octets, and not an
// IP literal. It refuses the port, path, query, fragment, userinfo and
// whitespace characters that would otherwise reach the HTTP-01 fetch URL and
// the EAB suffix match (C0450).
func validDNSIdentifier(name string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	host := strings.TrimPrefix(name, "*.")
	if host == "" {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return false
			}
		}
	}
	return true
}

// Domains returns the identifier values in order.
func (o OrderRequest) Domains() []string {
	ds := make([]string, 0, len(o.Identifiers))
	for _, id := range o.Identifiers {
		ds = append(ds, id.Value)
	}
	return ds
}

// ParseFinalizeRequest decodes a finalize payload (RFC 8555 §7.4) and returns the
// DER-encoded CSR. It is exported so it can be fuzzed against the exact
// production path. It fails closed on a malformed body, a non-base64url CSR, or
// an empty CSR.
func ParseFinalizeRequest(payload []byte) ([]byte, error) {
	var raw struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(payload, &raw); err != nil {
		return nil, fmt.Errorf("acme: malformed finalize: %w", err)
	}
	der, err := base64.RawURLEncoding.DecodeString(raw.CSR)
	if err != nil {
		return nil, fmt.Errorf("acme: finalize CSR is not base64url: %w", err)
	}
	if len(der) == 0 {
		return nil, fmt.Errorf("acme: finalize CSR is empty")
	}
	return der, nil
}

// RevokeRequest is the decoded body of a revokeCert request (RFC 8555 §7.6).
type RevokeRequest struct {
	CertDER []byte // the DER-encoded certificate to revoke
	Reason  int    // RFC 5280 CRLReason (0 if absent)
}

// ParseRevokeRequest decodes a revokeCert payload (RFC 8555 §7.6): a base64url
// (DER) certificate and an optional integer reason code. Exported so it can be
// fuzzed against the exact production path; it fails closed on a malformed body, a
// non-base64url certificate, an empty certificate, or an unassigned RFC 5280
// reason code. Validate before any revocation state or CRL outbox is written.
func ParseRevokeRequest(payload []byte) (RevokeRequest, error) {
	var raw struct {
		Certificate string `json:"certificate"`
		Reason      *int   `json:"reason"`
	}
	if err := json.Unmarshal(payload, &raw); err != nil {
		return RevokeRequest{}, fmt.Errorf("acme: malformed revokeCert: %w", err)
	}
	der, err := base64.RawURLEncoding.DecodeString(raw.Certificate)
	if err != nil {
		return RevokeRequest{}, fmt.Errorf("acme: revokeCert certificate is not base64url: %w", err)
	}
	if len(der) == 0 {
		return RevokeRequest{}, fmt.Errorf("acme: revokeCert certificate is empty")
	}
	out := RevokeRequest{CertDER: der}
	if raw.Reason != nil {
		if !crypto.ValidCRLReasonCode(*raw.Reason) {
			return RevokeRequest{}, fmt.Errorf("acme: revokeCert reason %d is not an assigned RFC 5280 CRL reason", *raw.Reason)
		}
		out.Reason = *raw.Reason
	}
	return out, nil
}

// KeyChangeInner is the decoded payload of the INNER JWS of a keyChange request
// (RFC 8555 §7.3.5): the account URL whose key is rolling over and the account's
// current (old) key as a JWK.
type KeyChangeInner struct {
	Account string          // the account URL
	OldKey  json.RawMessage // the account's current key (JWK)
}

// ParseKeyChangeInner decodes the inner-JWS payload of a keyChange request.
// Exported so it can be fuzzed against the exact production path; it fails closed on
// a malformed body, a missing account URL, or a missing oldKey.
func ParseKeyChangeInner(payload []byte) (KeyChangeInner, error) {
	var raw struct {
		Account string          `json:"account"`
		OldKey  json.RawMessage `json:"oldKey"`
	}
	if err := json.Unmarshal(payload, &raw); err != nil {
		return KeyChangeInner{}, fmt.Errorf("acme: malformed keyChange inner payload: %w", err)
	}
	if raw.Account == "" {
		return KeyChangeInner{}, fmt.Errorf("acme: keyChange inner payload has no account URL")
	}
	if len(raw.OldKey) == 0 {
		return KeyChangeInner{}, fmt.Errorf("acme: keyChange inner payload has no oldKey")
	}
	return KeyChangeInner{Account: raw.Account, OldKey: raw.OldKey}, nil
}
