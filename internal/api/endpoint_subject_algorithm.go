// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/store"
)

// Algorithm choice is reviewed input, not a hint to a CA. A host retains the
// ML-DSA private key across CSR signing and installation. Receiver compatibility
// still requires the host's configured native readback and independent clients.
func validateEndpointSubjectChoice(algorithm string, target endpointBindingTargetSummary) error {
	if err := store.ValidateEndpointSubjectAlgorithm(algorithm); err != nil {
		return errWithStatus(http.StatusBadRequest, err)
	}
	if algorithm == "" || algorithm == string(crypto.ECDSAP256) {
		return nil
	}
	if !relay.ExecutesOnHost(target.Connector) || !custody.TargetExecutorIsAgent(target.Config) {
		return errStatus(http.StatusUnprocessableEntity, "ML-DSA endpoint enrollment requires executor=agent so the serving host keeps the private key through issuance and installation; no key or certificate was generated")
	}
	return nil
}

// Omission retains an existing endpoint's durable algorithm intent, including
// when creating a replacement. It must not silently downgrade a PQC listener.
func endpointSubjectChoice(requested string, existing, replaced *identityResponse) (string, error) {
	if requested != "" {
		return requested, store.ValidateEndpointSubjectAlgorithm(requested)
	}
	source := existing
	if source == nil {
		source = replaced
	}
	if source == nil {
		return "", nil
	}
	var attributes map[string]json.RawMessage
	if len(source.Attributes) != 0 {
		if err := json.Unmarshal(source.Attributes, &attributes); err != nil {
			return "", errStatus(http.StatusConflict, "existing subject algorithm cannot be read; review the identity before enrollment")
		}
	}
	raw, present := attributes["subject_key_algorithm"]
	if !present {
		return "", nil
	}
	var algorithm string
	if err := json.Unmarshal(raw, &algorithm); err != nil || algorithm == "" {
		return "", errStatus(http.StatusConflict, "existing subject_key_algorithm must name a supported algorithm; review the identity before enrollment")
	}
	if err := store.ValidateEndpointSubjectAlgorithm(algorithm); err != nil {
		return "", errWithStatus(http.StatusConflict, err)
	}
	return algorithm, nil
}

// endpointKeyChange says which key a site has now and which it will get, and, when the two
// differ in type, writes that down as a change. A host key is ECDSA P-256 or ML-DSA, so a site
// that has an RSA key now gets another type, and the person must see that before confirming.
func (a *API) endpointKeyChange(ctx context.Context, tenantID string, target endpointBindingTargetSummary, algorithm string) (current, next, change string) {
	next = "ECDSA P-256"
	if algorithm != "" && algorithm != "ECDSA-P256" {
		next = algorithm
	}
	var cfg struct {
		VerifyAddress string `json:"verify_address"`
	}
	if json.Unmarshal(target.Config, &cfg) != nil || a.store == nil {
		return "", next, ""
	}
	kind, bits, found, err := a.store.ActiveCertificateKeyAt(ctx, tenantID, cfg.VerifyAddress)
	if err != nil || !found || kind == "" {
		return "", next, ""
	}
	current = kind
	if bits > 0 {
		current = fmt.Sprintf("%s %d", kind, bits)
	}
	if strings.EqualFold(kind, "ECDSA") && strings.HasPrefix(next, "ECDSA") {
		return current, next, ""
	}
	return current, next, "The key type changes: " + cfg.VerifyAddress + " uses " + current + " now, and the new key is " + next +
		". A host key is ECDSA P-256 or ML-DSA; trstctl does not offer " + kind + " here. Choose subject_key_algorithm to pick the new type yourself."
}

// endpointKeyTypeChanges reports whether the key a site gets is of another type than the one it has.
func endpointKeyTypeChanges(current, next string) bool {
	family := func(key string) string {
		key = strings.ToUpper(key)
		if i := strings.IndexAny(key, " -"); i > 0 {
			return key[:i]
		}
		return key
	}
	return family(current) != family(next)
}
