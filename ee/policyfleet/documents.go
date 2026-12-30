// SPDX-License-Identifier: LicenseRef-trstctl-EE

package policyfleet

import (
	"encoding/json"
	"net/http"
	"time"

	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/estate"
)

// The documents that travel between a center and a site. A signed document's
// format is the kind that the signer admits, so neither passes for the other.
const (
	cardFormat   = "trstctl.policy-center-card/v1"
	offerFormat  = jose.ArtifactPolicyOffer
	reportFormat = jose.ArtifactPolicyReport

	// An offer that was signed longer ago than this is refused, so that an old
	// file cannot be handed to a site that never saw a newer one.
	offerLifetime = 14 * 24 * time.Hour
	clockSlack    = 10 * time.Minute

	maxDocumentBytes = 4 << 20
)

// Card is what a center hands an installation that it wants to offer releases to.
type Card struct {
	Format       string `json:"format"`
	EnrollmentID string `json:"enrollment_id"`
	Center       string `json:"center"`
	// SiteFingerprint is the key of the installation that the card is meant for.
	SiteFingerprint string          `json:"site_fingerprint"`
	Fingerprint     string          `json:"fingerprint"`
	PublicJWKS      json.RawMessage `json:"public_jwks"`
}

// Signed is a document and its signature, as it travels.
type Signed struct {
	Format string `json:"format"`
	Signed string `json:"signed"`
}

// Offer is what a center asks of one site, signed by the center.
type Offer struct {
	EnrollmentID string    `json:"enrollment_id"`
	Sequence     int64     `json:"sequence"`
	IssuedAt     time.Time `json:"issued_at"`
	Action       string    `json:"action"`
	RolloutID    string    `json:"rollout_id,omitempty"`
	Release      *Release  `json:"release,omitempty"`
}

// ReportedExemption is an exemption as the center is told of it.
type ReportedExemption struct {
	ID                  string    `json:"id"`
	Object              Ref       `json:"object"`
	AccountableOwner    string    `json:"accountable_owner"`
	Reason              string    `json:"reason"`
	CompensatingControl string    `json:"compensating_control"`
	EndsAt              time.Time `json:"ends_at"`
	Closed              bool      `json:"closed"`
	Expired             bool      `json:"expired"`
}

// Report is how a site stands, signed by the site.
type Report struct {
	EnrollmentID string    `json:"enrollment_id"`
	Sequence     int64     `json:"sequence"`
	IssuedAt     time.Time `json:"issued_at"`
	Kinds        []string  `json:"kinds"`
	Ended        bool      `json:"ended,omitempty"`
	// OfferSequence, ReleaseID and State say what the site did with the newest offer.
	OfferSequence int64  `json:"offer_sequence"`
	ReleaseID     string `json:"release_id,omitempty"`
	State         string `json:"state"`
	Why           string `json:"why,omitempty"`
	Items         []Item `json:"items,omitempty"`
	// Follows is the release that the site holds now, 0 when it holds none.
	Follows    int                 `json:"follows"`
	Drift      []Ref               `json:"drift,omitempty"`
	Exemptions []ReportedExemption `json:"exemptions,omitempty"`
}

func (r *Report) mentions() []*string {
	out := []*string{&r.Why}
	for i := range r.Items {
		out = append(out, &r.Items[i].Key, &r.Items[i].Error)
	}
	for i := range r.Drift {
		out = append(out, &r.Drift[i].Key)
	}
	for i := range r.Exemptions {
		e := &r.Exemptions[i]
		out = append(out, &e.Object.Key, &e.AccountableOwner, &e.Reason, &e.CompensatingControl)
	}
	return out
}

// Signer signs what leaves this installation.
type Signer interface {
	SignArtifact(string, []byte) (string, error)
	PublicJWKS() ([]byte, error)
}

func seal(signer Signer, format string, document any) (Signed, error) {
	payload, err := json.Marshal(document)
	if err != nil {
		return Signed{}, err
	}
	token, err := signer.SignArtifact(format, payload)
	if err != nil {
		return Signed{}, err
	}
	return Signed{Format: format, Signed: token}, nil
}

// open verifies the signature with the pinned keys and reads the document.
func open(jwks []byte, format string, in Signed, document any, who string) error {
	forged := refuseAs(http.StatusForbidden, "The signature is not from the %s that was registered here. Nothing was changed. Ask them to send a new document.", who)
	if in.Format != format || len(in.Signed) > maxDocumentBytes {
		return refuse("This is not a %s document. Choose the file that the %s saved.", who, who)
	}
	keys, err := jose.ParseJWKSet(jwks)
	if err != nil {
		return forged
	}
	payload, err := keys.VerifyArtifact(in.Signed, format)
	if err != nil {
		return forged
	}
	if err := json.Unmarshal(payload, document); err != nil {
		return refuse("The signed document cannot be read. Ask the %s for a new one.", who)
	}
	return nil
}

// fingerprint is the short form of a set of public keys that two people compare.
func fingerprint(jwks []byte) string { return estate.Fingerprint(jwks) }
