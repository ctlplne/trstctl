// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// EventSPIFFEUpstreamJWTKeyPublished records a JWT signing key a SPIRE server
// published through the trstctl upstream authority plugin (A205).
const EventSPIFFEUpstreamJWTKeyPublished = "spiffe.upstream_jwt_key.published"

// EventSPIFFEUpstreamJWTKeyRevoked records the removal of a published key from
// the served set (N0025).
const EventSPIFFEUpstreamJWTKeyRevoked = "spiffe.upstream_jwt_key.revoked"

// SPIFFEUpstreamJWTKeyPublished is one published key: public material only.
// The publisher is the event's actor. TrustDomain, CAID and ApprovalID are the
// upstream standing approval the publisher held (N0025); an event recorded
// before N0025 has none of them and projects an unattributed key that is not
// served.
type SPIFFEUpstreamJWTKeyPublished struct {
	KeyID string `json:"key_id"`
	// PublicKey is the PKIX DER public key (base64 in JSON).
	PublicKey   []byte     `json:"public_key"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	Tainted     bool       `json:"tainted,omitempty"`
	TrustDomain string     `json:"trust_domain,omitempty"`
	CAID        string     `json:"ca_id,omitempty"`
	ApprovalID  string     `json:"approval_id,omitempty"`
}

// SPIFFEUpstreamJWTKeyRevoked removes one key from the served set. The
// revoker is the event's actor; the reason is that administrator's own words.
type SPIFFEUpstreamJWTKeyRevoked struct {
	KeyID  string `json:"key_id"`
	Reason string `json:"reason"`
}

var spiffeJWTKeyIDRE = regexp.MustCompile(`^[\x21-\x7e]{1,256}$`)

// ValidateSPIFFEUpstreamJWTKeyPublished checks a published key: a printable
// key ID and a PKIX public key of a supported algorithm.
func ValidateSPIFFEUpstreamJWTKeyPublished(pl SPIFFEUpstreamJWTKeyPublished) error {
	if !spiffeJWTKeyIDRE.MatchString(pl.KeyID) {
		return errors.New("a JWT key needs a key ID of 1 to 256 printable characters")
	}
	if len(pl.PublicKey) > 4096 {
		return errors.New("the JWT public key is too large")
	}
	if err := crypto.ValidatePublicKeyDER(pl.PublicKey); err != nil {
		return fmt.Errorf("the JWT public key is not a supported PKIX key: %w", err)
	}
	return nil
}

func (p *Projector) applySPIFFEUpstreamJWTKeyTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	if e.Type == EventSPIFFEUpstreamJWTKeyRevoked {
		var pl SPIFFEUpstreamJWTKeyRevoked
		if err := decode(e, &pl); err != nil {
			return true, err
		}
		if !spiffeJWTKeyIDRE.MatchString(pl.KeyID) {
			return true, fmt.Errorf("projections: %s: a JWT key needs a key ID of 1 to 256 printable characters", e.Type)
		}
		revoker := ""
		if e.Actor != nil {
			revoker = e.Actor.Subject
		}
		return true, p.store.ApplySPIFFEUpstreamJWTKeyRevokedTx(ctx, tx, e.TenantID, pl.KeyID, revoker, pl.Reason, e.Time, e.Sequence)
	}
	if e.Type != EventSPIFFEUpstreamJWTKeyPublished {
		return false, nil
	}
	var pl SPIFFEUpstreamJWTKeyPublished
	if err := decode(e, &pl); err != nil {
		return true, err
	}
	if err := ValidateSPIFFEUpstreamJWTKeyPublished(pl); err != nil {
		return true, fmt.Errorf("projections: %s: %w", e.Type, err)
	}
	publisher := ""
	if e.Actor != nil {
		publisher = e.Actor.Subject
	}
	return true, p.store.ApplySPIFFEUpstreamJWTKeyPublishedTx(ctx, tx, store.SPIFFEUpstreamJWTKey{
		TenantID: e.TenantID, KeyID: pl.KeyID, PublicKeyDER: pl.PublicKey, ExpiresAt: pl.ExpiresAt,
		Tainted: pl.Tainted, TrustDomain: pl.TrustDomain, CAID: pl.CAID, ApprovalID: pl.ApprovalID, PublishedBy: publisher, PublishedAt: e.Time, UpdatedAt: e.Time,
		EventSequence: e.Sequence,
	})
}
