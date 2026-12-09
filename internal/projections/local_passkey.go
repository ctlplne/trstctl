// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

const (
	EventLocalWebAuthnRegistered     = "auth.local.passkey.registered"
	EventLocalWebAuthnUsed           = "auth.local.passkey.used"
	EventLocalWebAuthnCounterWarning = "auth.local.passkey.counter_warning"
)

// LocalPasskeyRegistered holds only public indices and an authenticated record
// of the immutable public verifier. The authenticator keeps the private key.
type LocalPasskeyRegistered struct {
	Subject        string    `json:"subject"`
	RPID           string    `json:"rp_id"`
	CredentialID   []byte    `json:"credential_id"`
	UserHandle     []byte    `json:"user_handle"`
	SealedVerifier []byte    `json:"sealed_verifier"`
	Counter        uint32    `json:"counter"`
	RegisteredAt   time.Time `json:"registered_at"`
}

// LocalPasskeyAAD authenticates the lookup fields used to find and reopen a
// verifier. It binds the envelope to its tenant, account and source event.
func LocalPasskeyAAD(tenant, subject, rp, eventID string, credentialID, handle []byte) ([]byte, error) {
	if len(credentialID) == 0 || len(credentialID) > 1023 || len(handle) != 32 {
		return nil, errors.New("invalid passkey identifier")
	}
	parts := []string{"trstctl/local-passkey/v1", tenant, subject, rp, eventID}
	for _, part := range parts {
		if part == "" || strings.ContainsRune(part, 0) {
			return nil, errors.New("invalid passkey event binding")
		}
	}
	parts = append(parts, base64.RawURLEncoding.EncodeToString(credentialID), base64.RawURLEncoding.EncodeToString(handle))
	return []byte(strings.Join(parts, "\x00")), nil
}

type LocalPasskeyUsed struct {
	Subject        string    `json:"subject"`
	RPID           string    `json:"rp_id"`
	CredentialID   []byte    `json:"credential_id"`
	RegistrationID string    `json:"registration_id"`
	Counter        uint32    `json:"counter"`
	UsedAt         time.Time `json:"used_at"`
}

type LocalPasskeyCounterWarning struct {
	Subject        string    `json:"subject"`
	RegistrationID string    `json:"registration_id"`
	Previous       uint32    `json:"previous"`
	Observed       uint32    `json:"observed"`
	At             time.Time `json:"at"`
}

func (p *Projector) applyLocalPasskeyTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	switch e.Type {
	case EventLocalWebAuthnRegistered:
		var pl LocalPasskeyRegistered
		if err := decode(e, &pl); err != nil {
			return true, err
		}
		return true, p.store.ApplyLocalPasskeyRegisteredTx(ctx, tx, e.TenantID, pl.Subject, store.LocalPasskey{
			RegistrationSequence: e.Sequence, RPID: pl.RPID, CredentialID: pl.CredentialID,
			UserHandle: pl.UserHandle, SealedVerifier: pl.SealedVerifier, SourceEventID: e.ID, Counter: pl.Counter, RegisteredAt: pl.RegisteredAt,
		})
	case EventLocalWebAuthnUsed:
		var pl LocalPasskeyUsed
		if err := decode(e, &pl); err != nil {
			return true, err
		}
		return true, p.store.ApplyLocalPasskeyUsedTx(ctx, tx, e.TenantID, pl.RPID, pl.RegistrationID, pl.CredentialID, pl.Counter)
	case EventLocalWebAuthnCounterWarning:
		var pl LocalPasskeyCounterWarning
		return true, decode(e, &pl)
	}
	return false, nil
}
