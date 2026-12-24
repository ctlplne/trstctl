// SPDX-License-Identifier: BUSL-1.1

package acme

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/profile"
)

const (
	acmeEventPrefix             = "acme."
	acmeEventAccountUpserted    = "acme.account.upserted"
	acmeEventOrderCreated       = "acme.order.created"
	acmeEventChallengeValidated = "acme.challenge.validated"
	acmeEventCertificateIssued  = "acme.certificate.issued"
	acmeEventCertificateRevoked = "acme.certificate.revoked"
	acmeEventEarlyRenewalMarked = "acme.ari.early_renewal_marked"
)

// StateEventTypes is the exact retained fact set needed to rebuild an ACME
// server's account, order, issuance, revocation, and ARI state. Audit-only ACME
// events do not change this state. Keep this list aligned with the cases in
// applyStateEventLocked when adding a new persisted state transition.
func StateEventTypes() []string {
	return []string{
		acmeEventAccountUpserted, acmeEventOrderCreated,
		acmeEventChallengeValidated, acmeEventCertificateIssued,
		acmeEventCertificateRevoked, acmeEventEarlyRenewalMarked,
		acmeEventEABPolicyUpdated, acmeEventEABCredentialRotated, acmeEventEABDisabled,
	}
}

type eventLog interface {
	Append(context.Context, events.Event) (events.Event, error)
	Replay(context.Context, uint64, func(events.Event) error) error
}

type conditionalEventLog interface {
	ObserveAppendSubject(context.Context, string, string) (events.AppendSubjectPosition, error)
	AppendAtSubjectPosition(context.Context, events.Event, events.AppendSubjectPosition) (events.Event, error)
}

type acmeAccountEvent struct {
	Seq     int             `json:"seq,omitempty"`
	ID      string          `json:"id"`
	URL     string          `json:"url"`
	JWK     json.RawMessage `json:"jwk"`
	Contact []string        `json:"contact,omitempty"`
	Status  string          `json:"status"`
	// EABKeyID records which external account credential authorized this account
	// (epic B4). Omitted for accounts created without EAB, and absent from events
	// written before B4 — a replayed pre-B4 account comes back unscoped, which is
	// what it was.
	EABKeyID string `json:"eab_key_id,omitempty"`
}

type acmeOrderState struct {
	ID                string    `json:"id"`
	AccountURL        string    `json:"account_url"`
	IssuanceKey       string    `json:"issuance_key,omitempty"`
	Domains           []string  `json:"domains"`
	AuthzIDs          []string  `json:"authz_ids"`
	Status            string    `json:"status"`
	AuthMode          string    `json:"auth_mode,omitempty"`
	CertID            string    `json:"cert_id,omitempty"`
	Replaces          string    `json:"replaces,omitempty"`
	Profile           string    `json:"profile,omitempty"`
	NotAfterUnix      int64     `json:"not_after_unix,omitempty"` // the end of validity the client asked for
	AttestedKeySHA256 string    `json:"attested_key_sha256,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	// DeviceAttestation is the evidence of a device-bound attested key, kept
	// so the issued certificate can carry it (A131).
	DeviceAttestation *acmeDeviceAttestationState `json:"device_attestation,omitempty"`
	// IdentifierType is "email" for an S/MIME order (P15); absent is dns.
	IdentifierType string `json:"identifier_type,omitempty"`
	// FactoryBirth (P12-L2) is the birth certificate that answered the
	// order's device-attest-01.
	FactoryBirth *FactoryBirthGrant `json:"factory_birth,omitempty"`
}

// acmeDeviceAttestationState is the retained evidence behind a device-bound
// key: the attestation exactly as the device sent it and the canonical binding
// whose SHA-256 it signed.
type acmeDeviceAttestationState struct {
	Format                       string    `json:"format"`
	Credential                   []byte    `json:"credential"`
	Binding                      []byte    `json:"binding"`
	PublicKeySHA256              []byte    `json:"public_key_sha256"`
	AttestationCertificateSHA256 []byte    `json:"attestation_certificate_sha256"`
	TrustedRootsSHA256           []byte    `json:"trusted_roots_sha256"`
	VerifiedAt                   time.Time `json:"verified_at"`
}

// issueEvidence is the evidence in the shape the issuing CA takes.
func (a *acmeDeviceAttestationState) issueEvidence() *ca.DeviceAttestation {
	if a == nil {
		return nil
	}
	return &ca.DeviceAttestation{
		Format: a.Format, Credential: append([]byte(nil), a.Credential...),
		Binding:                      append([]byte(nil), a.Binding...),
		PublicKeySHA256:              append([]byte(nil), a.PublicKeySHA256...),
		AttestationCertificateSHA256: append([]byte(nil), a.AttestationCertificateSHA256...),
		TrustedRootsSHA256:           append([]byte(nil), a.TrustedRootsSHA256...),
		VerifiedAt:                   a.VerifiedAt,
	}
}

type acmeAuthorizationState struct {
	ID      string `json:"id"`
	OrderID string `json:"order_id"`
	Domain  string `json:"domain"`
	// IdentifierType is "email" for an RFC 8823 authorization (P15); absent
	// is dns, as every authorization recorded before P15.
	IdentifierType string               `json:"identifier_type,omitempty"`
	Status         string               `json:"status"`
	CreatedAt      time.Time            `json:"created_at"`
	Challenges     []acmeChallengeState `json:"challenges"`
}

type acmeChallengeState struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Token   string `json:"token"`
	Status  string `json:"status"`
	AuthzID string `json:"authz_id"`
	// email-reply-00 (P15): SHA-256 digests (hex) of token-part1 and of the
	// expected response — never the values — and the challenge mail's
	// Message-ID.
	EmailTokenPart1SHA256 string `json:"email_token_part1_sha256,omitempty"`
	EmailResponseSHA256   string `json:"email_response_sha256,omitempty"`
	EmailMessageID        string `json:"email_message_id,omitempty"`
}

type acmeOrderCreatedEvent struct {
	Seq            int                      `json:"seq,omitempty"`
	Order          acmeOrderState           `json:"order"`
	Authorizations []acmeAuthorizationState `json:"authorizations"`
}

type acmeChallengeValidatedEvent struct {
	ChallengeID       string `json:"challenge_id"`
	AuthzID           string `json:"authz_id"`
	OrderID           string `json:"order_id"`
	ChallengeStatus   string `json:"challenge_status"`
	AuthzStatus       string `json:"authz_status"`
	OrderStatus       string `json:"order_status,omitempty"`
	AttestedKeySHA256 string `json:"attested_key_sha256,omitempty"`
	// DeviceAttestation is present when the attested key is device-bound.
	DeviceAttestation *acmeDeviceAttestationState `json:"device_attestation,omitempty"`
	// FactoryBirth (P12-L2) is present when a factory birth certificate
	// answered the challenge.
	FactoryBirth *FactoryBirthGrant `json:"factory_birth,omitempty"`
}

type acmeIssuedState struct {
	AccountURL string `json:"account_url"`
	KeyThumb   string `json:"key_thumb,omitempty"`
	Serial     string `json:"serial,omitempty"`
	CertID     string `json:"cert_id"`
}

type acmeCertificateIssuedEvent struct {
	Seq            int             `json:"seq,omitempty"`
	OrderID        string          `json:"order_id"`
	CertID         string          `json:"cert_id"`
	CertificatePEM []byte          `json:"certificate_pem"`
	ARICertID      string          `json:"ari_cert_id,omitempty"`
	NotBefore      time.Time       `json:"not_before,omitempty"`
	NotAfter       time.Time       `json:"not_after,omitempty"`
	Fingerprint    string          `json:"fingerprint,omitempty"`
	Issued         acmeIssuedState `json:"issued"`
}

type acmeCertificateRevokedEvent struct {
	Fingerprint string    `json:"fingerprint"`
	Serial      string    `json:"serial,omitempty"`
	Reason      int       `json:"reason"`
	At          time.Time `json:"at"`
}

type acmeEarlyRenewalEvent struct {
	CertID string `json:"cert_id"`
}

// WithStateLog attaches the tenant-scoped source-of-truth event log and rebuilds
// the ACME serving view before traffic is accepted. A replay error is a startup
// error because serving with an incomplete account/order/cert view would lose ACME
// lifecycle correctness after restart.
func (s *Server) WithStateLog(ctx context.Context, tenantID string, log eventLog) (*Server, error) {
	if tenantID == "" {
		return nil, errors.New("acme: state log tenant_id is required")
	}
	if log == nil {
		return nil, errors.New("acme: state log is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stateTenantID = tenantID
	s.stateLog = log
	if s.stateScopeSource != nil {
		scope, err := s.stateScopeSource(ctx)
		if err != nil {
			return nil, fmt.Errorf("acme: resolve state scope: %w", err)
		}
		s.stateScope = scope
	}
	if err := s.replayStateScopeLocked(ctx); err != nil {
		s.stateTenantID = ""
		s.stateLog = nil
		return nil, fmt.Errorf("acme: replay state: %w", err)
	}
	return s, nil
}

func (s *Server) appendStateEventLocked(ctx context.Context, typ string, payload any) error {
	return s.appendStateEventAtPositionLocked(ctx, typ, payload, nil)
}

func (s *Server) appendStateEventAtPositionLocked(ctx context.Context, typ string, payload any, position *events.AppendSubjectPosition) error {
	if s.stateLog == nil {
		if position != nil {
			return errors.New("acme: conditional state append requires a state log")
		}
		return nil
	}
	if s.stateTenantID == "" {
		return errors.New("acme: state log configured without tenant_id")
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("acme: encode %s event: %w", typ, err)
	}
	event := events.Event{Type: typ, TenantID: s.stateTenantID, Data: data}
	var appended events.Event
	if position == nil {
		appended, err = s.stateLog.Append(ctx, event)
	} else {
		conditional, ok := s.stateLog.(conditionalEventLog)
		if !ok {
			return errors.New("acme: state log cannot conditionally append EAB orders")
		}
		appended, err = conditional.AppendAtSubjectPosition(ctx, event, *position)
	}
	if err != nil {
		return fmt.Errorf("acme: append %s event: %w", typ, err)
	}
	// The caller applies this event to the view itself; catching up skips it.
	if appended.Sequence > s.stateThrough {
		s.ownApplied[appended.Sequence] = true
	}
	return nil
}

// appendOrderWithEABQuotaLocked spends a bounded EAB grant in the same atomic
// broker operation that creates the order. Every contender observes the order
// subject, catches up its projection, checks the current policy, then appends
// only if no other order changed that subject. A failed append spends nothing.
// s.mu is held by the caller throughout this sequence.
func (s *Server) appendOrderWithEABQuotaLocked(ctx context.Context, payload acmeOrderCreatedEvent, acct *account, req OrderRequest, expectedProfile string) (string, error) {
	if acct == nil || acct.eabKeyID == "" {
		if acct != nil && s.meta.ExternalAccountRequired {
			return eabUnboundAccountDenial, nil
		}
		return "", s.appendStateEventLocked(ctx, acmeEventOrderCreated, payload)
	}
	cred := s.eabCredentials[acct.eabKeyID]
	if cred == nil {
		return "the external account credential that authorized this account is no longer configured", nil
	}
	conditional, supportsCAS := s.stateLog.(conditionalEventLog)
	if s.stateLog == nil || (!supportsCAS && cred.policy.MaxOrders == 0) {
		if reason := s.recheckEABOrderLocked(acct, req, expectedProfile); reason != "" {
			return reason, nil
		}
		return "", s.appendStateEventLocked(ctx, acmeEventOrderCreated, payload)
	}
	if !supportsCAS {
		return "", errors.New("acme: bounded EAB quota requires a conditional event log")
	}
	for attempt := 0; attempt < 8; attempt++ {
		position, err := conditional.ObserveAppendSubject(ctx, s.stateTenantID, acmeEventOrderCreated)
		if err != nil {
			return "", fmt.Errorf("acme: observe EAB order position: %w", err)
		}
		if err := s.catchUpLocked(ctx); err != nil {
			return "", err
		}
		if reason := s.recheckEABOrderLocked(acct, req, expectedProfile); reason != "" {
			return reason, nil
		}
		err = s.appendStateEventAtPositionLocked(ctx, acmeEventOrderCreated, payload, &position)
		if errors.Is(err, events.ErrAppendPositionChanged) {
			continue
		}
		return "", err
	}
	return "", errors.New("acme: EAB order quota is busy; retry the order")
}

func (s *Server) recheckEABOrderLocked(acct *account, req OrderRequest, expectedProfile string) string {
	cred := s.eabCredentials[acct.eabKeyID]
	if cred == nil {
		return "the external account credential that authorized this account is no longer configured"
	}
	if active, reason := cred.active(time.Now()); !active {
		return reason
	}
	if strings.TrimSpace(cred.policy.Profile) != expectedProfile {
		return "external account credential profile changed during order admission; retry"
	}
	for _, id := range req.Identifiers {
		if !cred.policy.permits(id.Value) {
			return "identifier " + id.Value + " is outside the scope of external account credential " + cred.keyID
		}
	}
	return ""
}

func (s *Server) applyStateEventLocked(ev events.Event) error {
	if ev.SchemaVersion != events.DefaultSchemaVersion {
		return fmt.Errorf("acme: unsupported %s schema version %d", ev.Type, ev.SchemaVersion)
	}
	switch ev.Type {
	case acmeEventAccountUpserted:
		var payload acmeAccountEvent
		if err := json.Unmarshal(ev.Data, &payload); err != nil {
			return fmt.Errorf("acme: decode account event: %w", err)
		}
		return s.applyAccountEventLocked(payload, ev.Time)
	case acmeEventOrderCreated:
		var payload acmeOrderCreatedEvent
		if err := json.Unmarshal(ev.Data, &payload); err != nil {
			return fmt.Errorf("acme: decode order event: %w", err)
		}
		return s.applyOrderCreatedEventLocked(payload, ev.Time)
	case acmeEventEABPolicyUpdated:
		var payload acmeEABPolicyUpdatedEvent
		if err := json.Unmarshal(ev.Data, &payload); err != nil {
			return fmt.Errorf("acme: decode EAB policy event: %w", err)
		}
		s.applyEABPolicyUpdatedLocked(payload)
		return nil
	case acmeEventEABCredentialRotated:
		var payload acmeEABCredentialRotatedEvent
		if err := json.Unmarshal(ev.Data, &payload); err != nil {
			return fmt.Errorf("acme: decode EAB rotation event: %w", err)
		}
		s.applyEABCredentialRotatedLocked(context.Background(), payload)
		return nil
	case acmeEventEABDisabled:
		var payload acmeEABDisabledEvent
		if err := json.Unmarshal(ev.Data, &payload); err != nil {
			return fmt.Errorf("acme: decode EAB disable event: %w", err)
		}
		if !validEABKeyID(payload.KeyID) {
			return errors.New("acme: malformed EAB disable event key id")
		}
		if cred := s.eabCredentials[payload.KeyID]; cred != nil {
			cred.mu.Lock()
			cred.disabledByOperator = payload.Disabled
			cred.mu.Unlock()
		}
		return nil
	case acmeEventChallengeValidated:
		var payload acmeChallengeValidatedEvent
		if err := json.Unmarshal(ev.Data, &payload); err != nil {
			return fmt.Errorf("acme: decode challenge event: %w", err)
		}
		return s.applyChallengeValidatedEventLocked(payload)
	case acmeEventCertificateIssued:
		var payload acmeCertificateIssuedEvent
		if err := json.Unmarshal(ev.Data, &payload); err != nil {
			return fmt.Errorf("acme: decode certificate event: %w", err)
		}
		return s.applyCertificateIssuedEventLocked(payload)
	case acmeEventCertificateRevoked:
		var payload acmeCertificateRevokedEvent
		if err := json.Unmarshal(ev.Data, &payload); err != nil {
			return fmt.Errorf("acme: decode revocation event: %w", err)
		}
		return s.applyCertificateRevokedEventLocked(payload)
	case acmeEventEarlyRenewalMarked:
		var payload acmeEarlyRenewalEvent
		if err := json.Unmarshal(ev.Data, &payload); err != nil {
			return fmt.Errorf("acme: decode early-renewal event: %w", err)
		}
		return s.applyEarlyRenewalEventLocked(payload)
	default:
		return nil
	}
}

func (s *Server) applyAccountEventLocked(payload acmeAccountEvent, at time.Time) error {
	if payload.URL == "" || payload.ID == "" || len(payload.JWK) == 0 {
		return errors.New("acme: malformed account event")
	}
	key, err := jose.ACMEKeyFromJWK(payload.JWK)
	if err != nil {
		return fmt.Errorf("acme: account key replay: %w", err)
	}
	acct := s.accounts[payload.URL]
	newAccount := acct == nil
	if acct == nil {
		acct = &account{url: payload.URL, lifecycle: &sync.RWMutex{}, createdAt: at}
	}
	oldID := acct.id
	if oldID != "" && oldID != payload.ID {
		// A rollover: the event sequence names each key the account held.
		acct.priorThumbprints = withPriorThumbprint(acct.priorThumbprints, oldID, payload.ID)
	}
	acct.id = payload.ID
	acct.key = key
	acct.jwk = copyRawMessage(payload.JWK)
	acct.contact = append([]string(nil), payload.Contact...)
	acct.status = payload.Status
	if acct.status == "" {
		acct.status = statusValid
	}
	// The authorizing credential is part of the account's identity: without it a
	// replayed account would come back unscoped and its next order would escape
	// the policy it was admitted under (B4).
	acct.eabKeyID = payload.EABKeyID
	s.accounts[acct.url] = acct
	if newAccount && acct.eabKeyID != "" {
		if cred := s.eabCredentials[acct.eabKeyID]; cred != nil {
			cred.recordAccountBound(at)
		}
	}
	if oldID != "" && oldID != acct.id {
		delete(s.byKey, oldID)
	}
	s.byKey[acct.id] = acct
	if acct.status == statusDeactivated {
		s.cancelAccountOrdersLocked(acct.url)
	}
	s.rememberSeq(payload.Seq)
	return nil
}

func (s *Server) applyOrderCreatedEventLocked(payload acmeOrderCreatedEvent, at time.Time) error {
	if payload.Order.ID == "" || payload.Order.AccountURL == "" {
		return errors.New("acme: malformed order event")
	}
	newOrder := s.orders[payload.Order.ID] == nil
	o := &order{
		id:         payload.Order.ID,
		accountURL: payload.Order.AccountURL,
		// Preserve the empty key of pre-upgrade orders: they may already have a
		// CSR-bound issuance committed before their certificate event was saved.
		issuanceKey:       payload.Order.IssuanceKey,
		domains:           append([]string(nil), payload.Order.Domains...),
		authzIDs:          append([]string(nil), payload.Order.AuthzIDs...),
		status:            payload.Order.Status,
		authMode:          profileACMEAuthMode(payload.Order.AuthMode),
		profile:           payload.Order.Profile,
		notAfter:          notAfterFromUnix(payload.Order.NotAfterUnix),
		certID:            payload.Order.CertID,
		replaces:          payload.Order.Replaces,
		attestedKeySHA256: payload.Order.AttestedKeySHA256,
		deviceAttestation: payload.Order.DeviceAttestation,
		identType:         payload.Order.IdentifierType,
		createdAt:         payload.Order.CreatedAt,
		factoryBirth:      payload.Order.FactoryBirth,
	}
	if o.status == "" {
		o.status = statusPending
	}
	s.orders[o.id] = o
	if owner := s.accounts[o.accountURL]; owner != nil {
		owner.ordered = true
	}
	if newOrder {
		if acct := s.accounts[o.accountURL]; acct != nil && acct.eabKeyID != "" {
			if cred := s.eabCredentials[acct.eabKeyID]; cred != nil {
				cred.recordOrder(at)
			}
		}
	}
	for _, azPayload := range payload.Authorizations {
		if azPayload.ID == "" || azPayload.OrderID == "" {
			return errors.New("acme: malformed authorization event")
		}
		az := &authorization{
			id:        azPayload.ID,
			orderID:   azPayload.OrderID,
			domain:    azPayload.Domain,
			identType: azPayload.IdentifierType,
			status:    azPayload.Status,
			createdAt: azPayload.CreatedAt,
		}
		if az.status == "" {
			az.status = statusPending
		}
		for _, chPayload := range azPayload.Challenges {
			if chPayload.ID == "" || chPayload.AuthzID == "" {
				return errors.New("acme: malformed challenge event")
			}
			ch := &challenge{
				id:      chPayload.ID,
				typ:     chPayload.Type,
				token:   chPayload.Token,
				status:  chPayload.Status,
				authzID: chPayload.AuthzID,

				emailTokenPart1SHA256: chPayload.EmailTokenPart1SHA256,
				emailResponseSHA256:   chPayload.EmailResponseSHA256,
				emailMessageID:        chPayload.EmailMessageID,
			}
			if ch.status == "" {
				ch.status = statusPending
			}
			az.challenges = append(az.challenges, ch)
			s.challenges[ch.id] = ch
		}
		s.authzs[az.id] = az
	}
	s.rememberSeq(payload.Seq)
	return nil
}

func (s *Server) applyChallengeValidatedEventLocked(payload acmeChallengeValidatedEvent) error {
	ch := s.challenges[payload.ChallengeID]
	az := s.authzs[payload.AuthzID]
	if ch == nil || az == nil {
		return errors.New("acme: challenge validation event references missing state")
	}
	ch.status = payload.ChallengeStatus
	if ch.status == "" {
		ch.status = statusValid
	}
	az.status = payload.AuthzStatus
	if az.status == "" {
		az.status = statusValid
	}
	if payload.OrderID != "" && payload.OrderStatus != "" {
		if o := s.orders[payload.OrderID]; o != nil {
			// Never move an order backward: events written before the guard in
			// acceptChallenge may carry a regression to ready (C0412).
			regress := payload.OrderStatus == statusReady &&
				(o.status == statusProcessing || o.status == statusValid || o.status == statusInvalid)
			if !regress {
				o.status = payload.OrderStatus
			}
			if payload.AttestedKeySHA256 != "" {
				o.attestedKeySHA256 = payload.AttestedKeySHA256
			}
			if payload.DeviceAttestation != nil {
				o.deviceAttestation = payload.DeviceAttestation
			}
			if payload.FactoryBirth != nil {
				o.factoryBirth = payload.FactoryBirth
			}
		}
	}
	return nil
}

func (s *Server) applyCertificateIssuedEventLocked(payload acmeCertificateIssuedEvent) error {
	if payload.OrderID == "" || payload.CertID == "" {
		return errors.New("acme: malformed certificate-issued event")
	}
	o := s.orders[payload.OrderID]
	if o == nil {
		return errors.New("acme: certificate-issued event references missing order")
	}
	o.certID = payload.CertID
	o.status = statusValid
	s.certs[payload.CertID] = append([]byte(nil), payload.CertificatePEM...)
	if payload.ARICertID != "" {
		s.ariWindows[payload.ARICertID] = ariWindow{notBefore: payload.NotBefore, notAfter: payload.NotAfter}
	}
	if payload.Fingerprint != "" {
		s.issued[payload.Fingerprint] = &issuedCert{
			accountURL: payload.Issued.AccountURL,
			keyThumb:   payload.Issued.KeyThumb,
			serial:     payload.Issued.Serial,
			certID:     payload.Issued.CertID,
		}
	}
	if payload.Issued.CertID != "" && payload.Issued.AccountURL != "" {
		if s.certOwner == nil {
			s.certOwner = map[string]string{}
		}
		s.certOwner[payload.Issued.CertID] = payload.Issued.AccountURL
	}
	s.rememberSeq(payload.Seq)
	return nil
}

func (s *Server) applyCertificateRevokedEventLocked(payload acmeCertificateRevokedEvent) error {
	if payload.Fingerprint == "" {
		return errors.New("acme: malformed certificate-revoked event")
	}
	s.revoked[payload.Fingerprint] = revocation{serial: payload.Serial, reason: payload.Reason, at: payload.At}
	return nil
}

func (s *Server) applyEarlyRenewalEventLocked(payload acmeEarlyRenewalEvent) error {
	if payload.CertID == "" {
		return errors.New("acme: malformed early-renewal event")
	}
	s.earlyRenew[payload.CertID] = true
	return nil
}

func accountEventFrom(acct *account, seq int) acmeAccountEvent {
	return acmeAccountEvent{
		Seq:      seq,
		ID:       acct.id,
		URL:      acct.url,
		JWK:      copyRawMessage(acct.jwk),
		Contact:  append([]string(nil), acct.contact...),
		Status:   acct.status,
		EABKeyID: acct.eabKeyID,
	}
}

func orderCreatedEventFrom(o *order, authzs []*authorization, seq int) acmeOrderCreatedEvent {
	payload := acmeOrderCreatedEvent{
		Seq: seq,
		Order: acmeOrderState{
			ID:                o.id,
			AccountURL:        o.accountURL,
			IssuanceKey:       o.issuanceKey,
			Domains:           append([]string(nil), o.domains...),
			AuthzIDs:          append([]string(nil), o.authzIDs...),
			Status:            o.status,
			AuthMode:          string(o.authMode),
			CertID:            o.certID,
			Replaces:          o.replaces,
			Profile:           o.profile,
			NotAfterUnix:      notAfterUnix(o.notAfter),
			AttestedKeySHA256: o.attestedKeySHA256,
			DeviceAttestation: o.deviceAttestation,
			IdentifierType:    o.identType,
			CreatedAt:         o.createdAt,
			FactoryBirth:      o.factoryBirth,
		},
	}
	for _, az := range authzs {
		azPayload := acmeAuthorizationState{
			ID:             az.id,
			OrderID:        az.orderID,
			Domain:         az.domain,
			IdentifierType: az.identType,
			Status:         az.status,
			CreatedAt:      az.createdAt,
		}
		for _, ch := range az.challenges {
			azPayload.Challenges = append(azPayload.Challenges, acmeChallengeState{
				ID:      ch.id,
				Type:    ch.typ,
				Token:   ch.token,
				Status:  ch.status,
				AuthzID: ch.authzID,

				EmailTokenPart1SHA256: ch.emailTokenPart1SHA256,
				EmailResponseSHA256:   ch.emailResponseSHA256,
				EmailMessageID:        ch.emailMessageID,
			})
		}
		payload.Authorizations = append(payload.Authorizations, azPayload)
	}
	return payload
}

func certificateIssuedEventFrom(orderID, certID, accountURL string, certificatePEM []byte, serial string, seq int) acmeCertificateIssuedEvent {
	payload := acmeCertificateIssuedEvent{
		Seq:            seq,
		OrderID:        orderID,
		CertID:         certID,
		CertificatePEM: append([]byte(nil), certificatePEM...),
		Issued:         acmeIssuedState{AccountURL: accountURL, Serial: serial, CertID: certID},
	}
	if block, _ := pem.Decode(certificatePEM); block != nil {
		if certid, err := certinfo.ARICertID(block.Bytes); err == nil {
			payload.ARICertID = certid
		}
		if fp := certFingerprint(block.Bytes); fp != "" {
			payload.Fingerprint = fp
		}
		if thumb, err := certinfo.PublicKeyJWKThumbprint(block.Bytes); err == nil {
			payload.Issued.KeyThumb = thumb
		}
		if info, err := certinfo.Inspect(block.Bytes); err == nil {
			payload.NotBefore = info.NotBefore
			payload.NotAfter = info.NotAfter
			if payload.Issued.Serial == "" {
				payload.Issued.Serial = info.SerialNumber
			}
		}
	}
	return payload
}

func challengeValidatedEventFrom(ch *challenge, az *authorization, o *order, orderStatus string) acmeChallengeValidatedEvent {
	payload := acmeChallengeValidatedEvent{
		ChallengeID:     ch.id,
		AuthzID:         az.id,
		OrderID:         az.orderID,
		ChallengeStatus: statusValid,
		AuthzStatus:     statusValid,
	}
	if o != nil {
		payload.OrderID = o.id
		payload.OrderStatus = orderStatus
	}
	return payload
}

func copyRawMessage(raw json.RawMessage) json.RawMessage {
	return append(json.RawMessage(nil), raw...)
}

func profileACMEAuthMode(raw string) profile.ACMEAuthMode {
	mode, err := profile.NormalizeACMEAuthMode(profile.ACMEAuthMode(raw))
	if err != nil {
		return profile.ACMEAuthModePublicTrust
	}
	return mode
}

func (s *Server) rememberSeq(seq int) {
	if seq > s.seq {
		s.seq = seq
	}
}

func notAfterUnix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func notAfterFromUnix(unix int64) time.Time {
	if unix == 0 {
		return time.Time{}
	}
	return time.Unix(unix, 0).UTC()
}
