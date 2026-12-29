// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/issuancerequest"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/ticketintake"
)

// defaultIssuanceRequestTTL is how long an unattended request waits.
//
// A request that never expires is a queue entry nobody is ever forced to look
// at, and a queue whose size only grows stops being read at all. Seven days is
// long enough to survive a holiday and short enough that the queue means
// something.
const defaultIssuanceRequestTTL = 7 * 24 * time.Hour

// ErrIssuanceRequestNotReady means the request is valid but has not reached the
// evidence-backed stage required by the attempted operation. The served API
// maps this to 409 so the console can explain the exact next step.
var ErrIssuanceRequestNotReady = errors.New("orchestrator: issuance request is not ready")

// ErrIssuanceRequestWrongRequester is a caller authorization failure, not a
// server fault. The API maps it to 403 while retaining the request unchanged.
var ErrIssuanceRequestWrongRequester = errors.New("orchestrator: only the requester may withdraw their own issuance request")

// ErrIssuanceDecisionIdentityInvalid is returned before an invalid link can
// become an immutable event or reach the read model.
var ErrIssuanceDecisionIdentityInvalid = errors.New("orchestrator: identity_id must name an existing identity in this tenant and is only allowed on approval or issuance")

// WithIssuanceRequestCSRInspector uses the served signer's public CSR proof
// verifier when the request is reviewed and reconciled.
func WithIssuanceRequestCSRInspector(inspect func([]byte) (crypto.CSRInfo, error)) OrchestratorOption {
	return func(o *Orchestrator) { o.issuanceRequestCSRInspector = inspect }
}

func (o *Orchestrator) inspectIssuanceRequestCSR(raw string) ([]byte, crypto.CSRInfo, error) {
	inspect := o.issuanceRequestCSRInspector
	if inspect == nil {
		inspect = crypto.InspectCSR
	}
	return crypto.ParsePublicCSRPEMWithInspector([]byte(raw), inspect)
}

// IssuanceRequestIssueIdempotencyKey is the stable mint identity shared by the
// preparation response, browser client, certificate record, and completion
// verifier. Retrying the same approved request can never mint under a new key.
func IssuanceRequestIssueIdempotencyKey(id string) string {
	return "issuance-request-issue:" + strings.TrimSpace(id)
}

// IssuanceRequestCertificateIdempotencyKey is the canonical outbox/certificate
// identity derived by the guarded requested->issued transition.
func IssuanceRequestCertificateIdempotencyKey(id string) string {
	return "issue:transition:" + IssuanceRequestIssueIdempotencyKey(id)
}

// ValidatePreparedIssuanceProfile checks the initial rule selected by an
// approved request against the exact revision about to be signed. Renewals
// follow the current revision and completed first issues retain their history.
func ValidatePreparedIssuanceProfile(identity store.Identity, binding *store.OperationApprovalIssuanceBinding) error {
	if identity.Status != string(StateRequested) || !bytes.Contains(identity.Attributes, []byte(`"issuance_request_id"`)) {
		return nil
	}
	var prepared struct {
		RequestID string `json:"issuance_request_id"`
		Name      string `json:"profile_name"`
		Version   int    `json:"profile_version"`
	}
	if err := json.Unmarshal(identity.Attributes, &prepared); err != nil {
		return fmt.Errorf("%w: cannot read the prepared certificate rule, submit a new request", ErrIssuanceRequestNotReady)
	}
	if prepared.RequestID == "" || (prepared.Name == "" && prepared.Version == 0) {
		// Compatibility requests may leave the profile to the deployment.
		return nil
	}
	if binding == nil || prepared.Name == "" || prepared.Version <= 0 ||
		prepared.Name != binding.ProfileName || prepared.Version != binding.ProfileVersion {
		return fmt.Errorf("%w: the certificate rule changed after preparation, submit a new request for the current rule", ErrIssuanceRequestNotReady)
	}
	return nil
}

// validateIssuanceRequestTransition keeps the request's approved public CSR
// attached to its one issuance command, including direct orchestrator callers.
func (o *Orchestrator) validateIssuanceRequestTransition(ctx context.Context, tenantID, identityID, key, csrPEM string) error {
	const prefix = "issuance-request-issue:"
	if !strings.HasPrefix(key, prefix) {
		return nil
	}
	id, err := uuid.Parse(strings.TrimPrefix(key, prefix))
	if err != nil || key != prefix+id.String() {
		return nil
	}
	request, err := o.store.GetIssuanceRequest(ctx, tenantID, id.String())
	if store.IsNotFound(err) {
		return fmt.Errorf("%w: request for issuance key is unavailable", ErrIssuanceRequestNotReady)
	}
	if err != nil {
		return err
	}
	if request.IdentityID != identityID || request.Status != issuancerequest.StateApproved ||
		strings.TrimSpace(request.CSRPEM) != csrPEM {
		return fmt.Errorf("%w: issuance command does not match the approved request and CSR", ErrIssuanceRequestNotReady)
	}
	// C0437: preparing does not extend the approval. The mint starts before the
	// request's deadline or not at all; one already started is past this check.
	if !request.ExpiresAt.IsZero() && !time.Now().Before(request.ExpiresAt) {
		return fmt.Errorf("%w: request %s passed its expires_at before its mint began; open a new request", ErrIssuanceRequestNotReady, request.ID)
	}
	return nil
}

// OpenIssuanceRequest records a new request (I3).
func (o *Orchestrator) OpenIssuanceRequest(ctx context.Context, tenantID string, in projections.IssuanceRequestOpened) (store.IssuanceRequest, error) {
	return o.openIssuanceRequest(ctx, tenantID, in, "")
}

// OpenIssuanceRequestFromRelay is the durable ticket-result receiver. Both the
// request and event identities derive from the outbox idempotency key, exact
// source, and ticket reference, so a crash after append but before job completion replays
// the same fact instead of opening a second request.
func (o *Orchestrator) OpenIssuanceRequestFromRelay(ctx context.Context, tenantID, resultKey string, in projections.IssuanceRequestOpened) (store.IssuanceRequest, error) {
	binding := tenantID + "\x00" + resultKey + "\x00" + in.TicketSource + "\x00" + in.TicketRef
	in.ID = uuid.NewSHA1(uuid.NameSpaceOID, []byte("ticket-intake-request\x00"+binding)).String()
	eventID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("ticket-intake-event\x00"+binding)).String()
	return o.openIssuanceRequest(ctx, tenantID, in, eventID)
}

func (o *Orchestrator) openIssuanceRequest(ctx context.Context, tenantID string, in projections.IssuanceRequestOpened, eventID string) (store.IssuanceRequest, error) {
	if strings.TrimSpace(in.Subject) == "" {
		return store.IssuanceRequest{}, fmt.Errorf("orchestrator: issuance request needs a subject")
	}
	in.CSRPEM = strings.TrimSpace(in.CSRPEM)
	in.CSRIdentifiers = nil
	if in.CSRPEM != "" {
		der, info, err := o.inspectIssuanceRequestCSR(in.CSRPEM)
		if err != nil {
			return store.IssuanceRequest{}, fmt.Errorf("%w: request CSR cannot be inspected: %v", ErrIssuanceRequestNotReady, err)
		}
		in.CSRIdentifiers = &projections.IssuanceRequestCSRIdentifiers{
			CommonName: info.CommonName, DNSNames: append([]string{}, info.DNSNames...), IPAddresses: append([]string{}, info.IPAddresses...),
			EmailAddresses: append([]string{}, info.EmailAddresses...), URIs: append([]string{}, info.URIs...),
			RequestedEKUs: append([]string{}, info.RequestedEKUs...),
			KeyAlgorithm:  info.KeyAlgorithm, SPKISHA256: info.SPKISHA256, CSRSHA256: crypto.SHA256Hex(der),
		}
	}
	if strings.TrimSpace(in.Requester) == "" {
		// Fail closed. A request with no requester cannot be separated from its
		// approver, so the separation-of-duties check would silently pass.
		return store.IssuanceRequest{}, fmt.Errorf(
			"orchestrator: issuance request needs a requester; without one the self-approval check " +
				"has nothing to compare and would pass by accident")
	}
	if in.IssuerSource == "" && in.IssuerID == "" {
		// Ticket and older API clients can omit the choice. Persist the
		// compatibility default so later retries have one exact authority.
		in.IssuerSource, in.IssuerID, in.IssuerName = "platform", "trstctl-issuing-ca", "trstctl built-in issuing CA"
	}
	if (in.IssuerSource == "platform" && in.IssuerID != "trstctl-issuing-ca") ||
		(in.IssuerSource != "platform" && in.IssuerSource != "private" && in.IssuerSource != "external") ||
		strings.TrimSpace(in.IssuerID) == "" {
		return store.IssuanceRequest{}, fmt.Errorf("orchestrator: incomplete or unsupported issuing authority; no CA was substituted")
	}
	if in.ID == "" {
		in.ID = uuid.NewString()
	}
	if in.ExpiresAt.IsZero() {
		in.ExpiresAt = time.Now().UTC().Add(defaultIssuanceRequestTTL)
	}
	payload, err := json.Marshal(in)
	if err != nil {
		return store.IssuanceRequest{}, err
	}
	var ev events.Event
	if eventID == "" {
		ev, err = o.emit(ctx, projections.EventIssuanceRequestOpened, tenantID, payload)
	} else {
		ev, err = o.emitPrepared(ctx, events.Event{
			ID: eventID, Type: projections.EventIssuanceRequestOpened, TenantID: tenantID, Data: payload,
		})
	}
	if err != nil {
		return store.IssuanceRequest{}, err
	}
	return store.IssuanceRequest{
		ID: in.ID, TenantID: tenantID, Subject: in.Subject, Profile: in.Profile,
		IssuerSource: in.IssuerSource, IssuerID: in.IssuerID, IssuerName: in.IssuerName,
		OwnerID: in.OwnerID, CSRPEM: in.CSRPEM, Requester: in.Requester, Justification: in.Justification,
		Origin: in.Origin, TicketRef: in.TicketRef, TicketSource: in.TicketSource, Status: issuancerequest.StateRequested,
		ExpiresAt: in.ExpiresAt, CreatedAt: ev.Time,
	}, nil
}

// DecideIssuanceRequest moves a request to a new state.
//
// The transition legality and the separation-of-duties rule are checked HERE,
// against the request's current stored state, rather than in the handler: a
// rule enforced by whichever handler happens to run is a rule that holds until
// somebody adds a second caller.
func (o *Orchestrator) DecideIssuanceRequest(ctx context.Context, tenantID, id, to, decidedBy, reason, identityID string) (store.IssuanceRequest, error) {
	return o.DecideIssuanceRequestAs(ctx, tenantID, id, to, decidedBy, reason, identityID, false)
}

// DecideIssuanceRequestAs is DecideIssuanceRequest with the explicit
// single-operator mark. With soleOperator the decider must be the requester,
// the decision must be an approval, and the tenant must hold single-operator
// standing; the decision is recorded with sole_operator. Without the mark
// nothing changes. Only this authenticated path takes the mark: a decision
// arriving from a ticket system never does.
func (o *Orchestrator) DecideIssuanceRequestAs(ctx context.Context, tenantID, id, to, decidedBy, reason, identityID string, soleOperator bool) (store.IssuanceRequest, error) {
	// Serialize the read and decision with profile activation. Otherwise a
	// reviewer could approve a retired version between the read and append.
	var result store.IssuanceRequest
	err := o.store.WithProjectionLock(ctx, func(lockCtx context.Context) error {
		var err error
		result, err = o.decideIssuanceRequestLocked(lockCtx, tenantID, id, to, decidedBy, reason, identityID, soleOperator)
		return err
	})
	return result, err
}

func (o *Orchestrator) decideIssuanceRequestLocked(ctx context.Context, tenantID, id, to, decidedBy, reason, identityID string, soleOperator bool) (store.IssuanceRequest, error) {
	current, err := o.store.GetIssuanceRequest(ctx, tenantID, id)
	if err != nil {
		return store.IssuanceRequest{}, err
	}
	if _, err := issuancerequest.Transition(current.Status, to); err != nil {
		return store.IssuanceRequest{}, err
	}
	// C0437: the deadline holds here too, not only in the sweep. A request past
	// its expires_at is not approved or denied; the sweep or this call's caller
	// expires it.
	if current.Status == issuancerequest.StateRequested && (to == issuancerequest.StateApproved || to == issuancerequest.StateDenied) &&
		!current.ExpiresAt.IsZero() && !time.Now().Before(current.ExpiresAt) {
		return store.IssuanceRequest{}, fmt.Errorf("%w: request %s passed its expires_at; open a new request",
			ErrIssuanceRequestNotReady, id)
	}
	// Expiry is the one transition with no decider: nobody chose it, time ran
	// out. Every other decision needs a principal who is not the requester.
	if to == issuancerequest.StateApproved || to == issuancerequest.StateDenied {
		if err := authz.MayDecide(ctx, tenantID); err != nil {
			return store.IssuanceRequest{}, err
		}
	}
	if to != issuancerequest.StateExpired && to != issuancerequest.StateIssued {
		if soleOperator {
			if err := o.checkIssuanceSoleOperator(ctx, tenantID, current.Requester, decidedBy, to); err != nil {
				return store.IssuanceRequest{}, err
			}
		} else if to == issuancerequest.StateApproved || to == issuancerequest.StateDenied {
			if err := issuancerequest.CanDecide(current.Requester, decidedBy); err != nil {
				return store.IssuanceRequest{}, err
			}
			if err := o.requesterIsNotDecider(ctx, tenantID, current.Requester, decidedBy); err != nil {
				return store.IssuanceRequest{}, err
			}
		}
	} else if soleOperator {
		return store.IssuanceRequest{}, fmt.Errorf("%w: a single-operator decision is an approval", store.ErrApprovalSoleOperatorUnavailable)
	}
	// Canceling is the requester's own right, and only theirs, until the
	// requester is taken off.
	if to == issuancerequest.StateCancelled && decidedBy != current.Requester && !requesterRemoved(ctx) {
		return store.IssuanceRequest{}, ErrIssuanceRequestWrongRequester
	}
	if to == issuancerequest.StateApproved && current.ProfileInactive {
		return store.IssuanceRequest{}, fmt.Errorf("%w: profile %s is no longer active; submit a new request for the current rule", ErrIssuanceRequestNotReady, current.Profile)
	}
	identityID = strings.TrimSpace(identityID)
	if identityID != "" {
		if to != issuancerequest.StateApproved && to != issuancerequest.StateIssued {
			return store.IssuanceRequest{}, ErrIssuanceDecisionIdentityInvalid
		}
		parsed, err := uuid.Parse(identityID)
		if err != nil {
			return store.IssuanceRequest{}, ErrIssuanceDecisionIdentityInvalid
		}
		identityID = parsed.String()
		if _, err := o.store.GetIdentity(ctx, tenantID, identityID); err != nil {
			if store.IsNotFound(err) {
				return store.IssuanceRequest{}, ErrIssuanceDecisionIdentityInvalid
			}
			return store.IssuanceRequest{}, err
		}
	}
	at := time.Now().UTC()
	csrDigest := ""
	if to == issuancerequest.StateApproved && strings.TrimSpace(current.CSRPEM) != "" {
		der, _, err := o.inspectIssuanceRequestCSR(current.CSRPEM)
		if err != nil {
			return store.IssuanceRequest{}, fmt.Errorf("%w: request CSR is unavailable for review: %v", ErrIssuanceRequestNotReady, err)
		}
		csrDigest = crypto.SHA256Hex(der)
	}
	payload, err := json.Marshal(projections.IssuanceRequestDecided{
		ID: id, Status: to, DecidedBy: decidedBy, Reason: reason,
		IdentityID: identityID, DecidedAt: at, CSRSHA256: csrDigest, SoleOperator: soleOperator,
		Names: o.issuanceRequestNames(current),
	})
	if err != nil {
		return store.IssuanceRequest{}, err
	}
	if _, err := o.emit(ctx, projections.EventIssuanceRequestDecided, tenantID, payload); err != nil {
		return store.IssuanceRequest{}, err
	}
	current.Status = to
	current.DecidedBy = decidedBy
	current.SoleOperator = soleOperator
	current.DecisionReason = reason
	current.DecidedAt = &at
	if identityID != "" {
		current.IdentityID = identityID
	}
	return current, nil
}

// checkIssuanceSoleOperator admits a requester approving their own issuance
// request: the decider is the requester (by subject, by their member record or as
// the one who created the requesting token), the decision is an approval, and the
// tenant has single-operator standing.
func (o *Orchestrator) checkIssuanceSoleOperator(ctx context.Context, tenantID, requester, decidedBy, to string) error {
	if to != issuancerequest.StateApproved {
		return fmt.Errorf("%w: a single-operator decision is an approval; withdraw the request instead", store.ErrApprovalSoleOperatorUnavailable)
	}
	isRequester, err := o.store.OwnRequest(ctx, tenantID, requester, decidedBy)
	if err != nil {
		return err
	}
	if !isRequester {
		member, err := o.store.GetTenantMember(ctx, tenantID, decidedBy)
		if err != nil && !store.IsNotFound(err) {
			return err
		}
		if err == nil {
			isRequester = issuancerequest.SameIdentity([]string{requester}, []string{member.Email, member.DisplayName})
		}
	}
	if !isRequester {
		return store.ErrApprovalSoleOperatorNotRequester
	}
	standing, err := o.store.SingleOperatorStanding(ctx, tenantID, decidedBy, authz.ApprovalCertificates)
	if err != nil {
		return err
	}
	if !standing {
		return store.ErrApprovalSoleOperatorUnavailable
	}
	return nil
}

// requesterIsNotDecider refuses a decider who is the request's requester
// under another identifier (A225-L1). A ticket's requester is recorded as the
// ticket system names them (an email or a display name), while the decider
// signs in under a login subject; comparing the two strings let the same
// person approve their own ticket. Each side's tenant member record adds its
// email and display name: the decider's to the decider, and, when the
// requester is a member subject, the requester's to the requester. A display
// name two people share refuses the second one too; another member decides.
func (o *Orchestrator) requesterIsNotDecider(ctx context.Context, tenantID, requester, decidedBy string) error {
	identifiers := func(subject string) ([]string, error) {
		ids := []string{subject}
		member, err := o.store.GetTenantMember(ctx, tenantID, subject)
		if err != nil {
			if store.IsNotFound(err) {
				return ids, nil
			}
			return nil, err
		}
		return append(ids, member.Email, member.DisplayName), nil
	}
	requesterIDs, err := identifiers(requester)
	if err != nil {
		return err
	}
	deciderIDs, err := identifiers(decidedBy)
	if err != nil {
		return err
	}
	if issuancerequest.SameIdentity(requesterIDs, deciderIDs) {
		return fmt.Errorf("%w: %s is this request's requester %q under another identifier, by their member record; "+
			"another member must decide it", issuancerequest.ErrRequesterCannotDecide, decidedBy, requester)
	}
	minter, err := o.store.DelegatedTokenMinterMatches(ctx, tenantID, requester, deciderIDs)
	if err != nil {
		return err
	}
	if minter {
		return fmt.Errorf("%w: %s minted a delegated token for requester %q; another member must decide it",
			issuancerequest.ErrRequesterCannotDecide, decidedBy, requester)
	}
	return nil
}

// PrepareIssuanceRequest creates or recovers the one deterministic requested
// identity bound to an approved first-class request. It does not mint anything;
// the returned public CSR still has to travel through the ordinary guarded
// identity transition and signer-backed outbox path.
func (o *Orchestrator) PrepareIssuanceRequest(ctx context.Context, tenantID, id, preparedBy string) (store.IssuanceRequest, store.Identity, error) {
	var request store.IssuanceRequest
	var identity store.Identity
	err := o.store.WithProjectionLock(ctx, func(lockCtx context.Context) error {
		current, err := o.store.GetIssuanceRequest(lockCtx, tenantID, id)
		if err != nil {
			return err
		}
		if current.Status != issuancerequest.StateApproved && current.Status != issuancerequest.StateIssued {
			return fmt.Errorf("%w: request %s is %s; only an approved request can be prepared",
				ErrIssuanceRequestNotReady, id, current.Status)
		}
		// C0437: an approval does not outlive the request's deadline. An issued
		// request is recovered as before.
		if current.Status == issuancerequest.StateApproved && !current.ExpiresAt.IsZero() && !time.Now().Before(current.ExpiresAt) {
			return fmt.Errorf("%w: request %s passed its expires_at; open a new request", ErrIssuanceRequestNotReady, id)
		}
		if strings.TrimSpace(current.OwnerID) == "" {
			return fmt.Errorf("%w: request %s has no owner_id; bind a real tenant owner before issuance",
				ErrIssuanceRequestNotReady, id)
		}

		profileName, profileVersion, err := o.ResolveIssuanceRequestProfileBinding(lockCtx, tenantID, current.Profile)
		if err != nil {
			return err
		}
		attrs, err := json.Marshal(map[string]any{
			"issuance_request_id":      current.ID,
			"profile_name":             profileName,
			"profile_version":          profileVersion,
			"purpose":                  current.Justification,
			"requester":                current.Requester,
			"issuing_authority_source": current.IssuerSource,
			"issuing_authority_id":     current.IssuerID,
		})
		if err != nil {
			return err
		}
		identityID := current.IdentityID
		if identityID == "" {
			identityID = uuid.NewSHA1(uuid.NameSpaceOID,
				[]byte("issuance-request-identity\x00"+tenantID+"\x00"+current.ID)).String()
		}
		identity, err = o.EnsureIdentity(lockCtx, tenantID, identityID, store.Identity{
			Kind: store.KindX509Certificate, Name: current.Subject, OwnerID: current.OwnerID,
			Attributes: attrs,
		})
		if err != nil {
			return err
		}
		if err := validatePreparedIssuanceIdentity(current, identity, profileName, profileVersion); err != nil {
			return err
		}
		if current.IdentityID == "" {
			at := time.Now().UTC()
			payload, err := json.Marshal(projections.IssuanceRequestPrepared{
				ID: current.ID, IdentityID: identity.ID, PreparedBy: preparedBy, PreparedAt: at,
			})
			if err != nil {
				return err
			}
			if _, err := o.emit(lockCtx, projections.EventIssuanceRequestPrepared, tenantID, payload); err != nil {
				return err
			}
			current.IdentityID = identity.ID
		}
		request = current
		return nil
	})
	return request, identity, err
}

// ResolveIssuanceRequestProfileBinding resolves the exact active profile revision
// used by both effect-free request preview/admission and later preparation. One
// shared rule prevents the review screen from saying a request is ready while the
// orchestrator would resolve a different or retired rule at mint time.
func (o *Orchestrator) ResolveIssuanceRequestProfileBinding(ctx context.Context, tenantID, binding string) (string, int, error) {
	name, version, err := parseIssuanceRequestProfileBinding(binding)
	if err != nil || name == "" {
		return name, version, err
	}
	var rec store.ProfileRecord
	if version > 0 {
		rec, err = o.store.GetProfileVersion(ctx, tenantID, name, version)
	} else {
		rec, err = o.store.GetActiveProfile(ctx, tenantID, name)
	}
	if err != nil {
		if store.IsNotFound(err) {
			return "", 0, fmt.Errorf("%w: profile %s is not available in this tenant; choose an active certificate rule",
				ErrIssuanceRequestNotReady, name)
		}
		return "", 0, err
	}
	if !rec.Active {
		return "", 0, fmt.Errorf("%w: profile %s:%d is no longer active; submit a new request for the current rule",
			ErrIssuanceRequestNotReady, rec.Name, rec.Version)
	}
	return rec.Name, rec.Version, nil
}

func parseIssuanceRequestProfileBinding(binding string) (string, int, error) {
	name, version, err := issuancerequest.ParseProfileBinding(binding)
	if err != nil {
		return "", 0, fmt.Errorf("%w: %v", ErrIssuanceRequestNotReady, err)
	}
	return name, version, nil
}

func validatePreparedIssuanceIdentity(request store.IssuanceRequest, identity store.Identity, profileName string, profileVersion int) error {
	if identity.Kind != store.KindX509Certificate || identity.Name != request.Subject || identity.OwnerID != request.OwnerID {
		return fmt.Errorf("%w: linked identity %s does not match request subject, owner, and X.509 kind",
			ErrIssuanceRequestNotReady, identity.ID)
	}
	var attrs struct {
		RequestID      string `json:"issuance_request_id"`
		ProfileName    string `json:"profile_name"`
		ProfileVersion int    `json:"profile_version"`
		IssuerSource   string `json:"issuing_authority_source"`
		IssuerID       string `json:"issuing_authority_id"`
	}
	if err := json.Unmarshal(identity.Attributes, &attrs); err != nil {
		return fmt.Errorf("%w: decode linked identity attributes: %v", ErrIssuanceRequestNotReady, err)
	}
	if attrs.RequestID != request.ID || attrs.ProfileName != profileName || attrs.ProfileVersion != profileVersion ||
		attrs.IssuerSource != request.IssuerSource || attrs.IssuerID != request.IssuerID {
		return fmt.Errorf("%w: linked identity %s does not match request and profile revision",
			ErrIssuanceRequestNotReady, identity.ID)
	}
	return nil
}

// validateCompletedIssuanceIdentity accepts the historical revision that was
// active when preparation and signing ran. A newer active revision must stop a
// not-yet-started mint, but it must not erase the truth that the old, exact
// revision already produced a real certificate.
func (o *Orchestrator) validateCompletedIssuanceIdentity(ctx context.Context, tenantID string, request store.IssuanceRequest, identity store.Identity) error {
	if identity.Kind != store.KindX509Certificate || identity.Name != request.Subject || identity.OwnerID != request.OwnerID {
		return fmt.Errorf("%w: linked identity %s does not match request subject, owner, and X.509 kind",
			ErrIssuanceRequestNotReady, identity.ID)
	}
	var attrs struct {
		RequestID      string `json:"issuance_request_id"`
		ProfileName    string `json:"profile_name"`
		ProfileVersion int    `json:"profile_version"`
		IssuerSource   string `json:"issuing_authority_source"`
		IssuerID       string `json:"issuing_authority_id"`
	}
	if err := json.Unmarshal(identity.Attributes, &attrs); err != nil {
		return fmt.Errorf("%w: decode linked identity attributes: %v", ErrIssuanceRequestNotReady, err)
	}
	requestedName, requestedVersion, err := parseIssuanceRequestProfileBinding(request.Profile)
	if err != nil {
		return err
	}
	profileMatches := attrs.ProfileName == requestedName && attrs.ProfileVersion == requestedVersion
	if requestedName != "" && requestedVersion == 0 {
		profileMatches = attrs.ProfileName == requestedName && attrs.ProfileVersion > 0
	}
	if attrs.RequestID != request.ID || !profileMatches ||
		attrs.IssuerSource != request.IssuerSource || attrs.IssuerID != request.IssuerID {
		return fmt.Errorf("%w: linked identity %s does not match request and historical profile revision",
			ErrIssuanceRequestNotReady, identity.ID)
	}
	if attrs.ProfileName != "" {
		if _, err := o.store.GetProfileVersion(ctx, tenantID, attrs.ProfileName, attrs.ProfileVersion); err != nil {
			return err
		}
	}
	return nil
}

// CompleteIssuanceRequest records the historical fulfillment proved by the exact
// signing command and its certificate. Later deployment, revocation or retirement
// cannot erase that fact; completion never changes the credential's current state.
func (o *Orchestrator) CompleteIssuanceRequest(ctx context.Context, tenantID, id string) (store.IssuanceRequest, error) {
	var completed store.IssuanceRequest
	err := o.store.WithProjectionLock(ctx, func(lockCtx context.Context) error {
		current, err := o.store.GetIssuanceRequest(lockCtx, tenantID, id)
		if err != nil {
			return err
		}
		if current.Status == issuancerequest.StateIssued {
			completed = current
			return nil
		}
		if current.Status != issuancerequest.StateApproved || current.IdentityID == "" {
			return fmt.Errorf("%w: request %s must be approved and prepared before completion",
				ErrIssuanceRequestNotReady, id)
		}
		identity, err := o.store.GetIdentity(lockCtx, tenantID, current.IdentityID)
		if err != nil {
			return err
		}
		if err := o.validateCompletedIssuanceIdentity(lockCtx, tenantID, current, identity); err != nil {
			return err
		}
		switch State(identity.Status) {
		case StateIssued, StateDeployed, StateRenewing, StateRenewalFailed, StateRevoked, StateRetired:
		default:
			return fmt.Errorf("%w: linked identity %s has no completed issuance", ErrIssuanceRequestNotReady, identity.ID)
		}
		result, err := o.store.GetIdentityIssuanceResult(lockCtx, tenantID, identity.ID, IssuanceRequestIssueIdempotencyKey(current.ID))
		if store.IsNotFound(err) || errors.Is(err, store.ErrIdempotencyConflict) {
			return fmt.Errorf("%w: exact issuance transition/result is unavailable or ambiguous", ErrIssuanceRequestNotReady)
		}
		if err != nil {
			return err
		}
		// The identity name is an operator-facing label. The certificate subject
		// and SANs come from the requester-held CSR and can legitimately differ.
		// The canonical issuance key is the exact command/result correlation;
		// owner, immutable issuance provenance, status, and real public bytes
		// close the remaining gaps; an ordinary import can change Source.
		if result.Certificate == nil {
			return fmt.Errorf("%w: signer-backed certificate for request %s is pending", ErrIssuanceRequestNotReady, current.ID)
		}
		certificate := *result.Certificate
		ownerMatches := certificate.OwnerID != nil && *certificate.OwnerID == current.OwnerID
		knownCertificateState := certificate.Status == "active" || certificate.Status == "superseded" || certificate.Status == "revoked"
		if !ownerMatches || certificate.IssuanceEventID == "" || !knownCertificateState ||
			(len(certificate.CertificateDER) == 0 || len(certificate.CertificatePEM) == 0) {
			return fmt.Errorf("%w: signer-backed certificate for request %s is not in inventory yet",
				ErrIssuanceRequestNotReady, current.ID)
		}
		if strings.TrimSpace(current.CSRPEM) != "" {
			_, requested, err := o.inspectIssuanceRequestCSR(current.CSRPEM)
			if err != nil {
				return fmt.Errorf("%w: approved CSR cannot be inspected", ErrIssuanceRequestNotReady)
			}
			issued, err := certinfo.InspectDER(certificate.CertificateDER)
			if err != nil || issued.CommonName != requested.CommonName || issued.SPKISHA256 != requested.SPKISHA256 ||
				!sameCertificateNames(issued.DNSNames, requested.DNSNames) ||
				!sameCertificateNames(issued.IPAddresses, requested.IPAddresses) ||
				!sameCertificateNames(append(issued.EmailAddresses, issued.SmtpUTF8Mailboxes...), requested.EmailAddresses) ||
				!sameCertificateNames(issued.URIs, requested.URIs) {
				return fmt.Errorf("%w: issued certificate identifiers differ from the approved CSR", ErrIssuanceRequestNotReady)
			}
		} else {
			issued, err := certinfo.InspectDER(certificate.CertificateDER)
			if err != nil || issued.CommonName != current.Subject {
				return fmt.Errorf("%w: generated certificate name differs from the approved request", ErrIssuanceRequestNotReady)
			}
		}
		// Attribute signing to its immutable original command, not to the person
		// or worker who later reconciles the request. Unattributed historical
		// events remain unattributed rather than fabricating a human issuer.
		issuedBy, err := o.issuanceRequestOriginalIssuer(lockCtx, tenantID, identity.ID, current.ID, current.CSRPEM)
		if err != nil {
			return err
		}
		at := certificate.CreatedAt.UTC()
		if at.IsZero() {
			return fmt.Errorf("%w: certificate recording time is missing", ErrIssuanceRequestNotReady)
		}
		payload, err := json.Marshal(projections.IssuanceRequestIssued{
			ID: current.ID, IdentityID: identity.ID, IssuedBy: issuedBy, IssuedAt: at,
		})
		if err != nil {
			return err
		}
		if _, err := o.emit(lockCtx, projections.EventIssuanceRequestIssued, tenantID, payload); err != nil {
			return err
		}
		current.Status, current.IssuedBy, current.IssuedAt = issuancerequest.StateIssued, issuedBy, &at
		completed = current
		return nil
	})
	return completed, err
}

func sameCertificateNames(a, b []string) bool {
	a = append([]string(nil), a...)
	b = append([]string(nil), b...)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func (o *Orchestrator) issuanceRequestOriginalIssuer(ctx context.Context, tenantID, identityID, requestID, csrPEM string) (string, error) {
	initial, found, err := o.store.IdentityInitialIssuance(ctx, tenantID, identityID)
	if err != nil {
		return "", err
	}
	if !found || initial.IdempotencyKey != IssuanceRequestIssueIdempotencyKey(requestID) || o.log == nil {
		return "", fmt.Errorf("%w: original issuance command is unavailable", ErrIssuanceRequestNotReady)
	}
	event, found, err := o.log.EventAtSequence(ctx, initial.Seq)
	if err != nil {
		return "", err
	}
	if !found || event.Sequence != initial.Seq || event.TenantID != tenantID || event.Type != projections.EventIdentityIssued {
		return "", fmt.Errorf("%w: original issuance event does not match", ErrIssuanceRequestNotReady)
	}
	if err := projections.ValidateLifecycleApprovalEvent(event); err != nil {
		return "", err
	}
	var command transitionPayload
	if err := json.Unmarshal(event.Data, &command); err != nil {
		return "", err
	}
	if command.IdentityID != identityID || command.From != StateRequested || command.To != StateIssued || command.IdempotencyKey != initial.IdempotencyKey ||
		strings.TrimSpace(command.SubjectCSRPEM) != strings.TrimSpace(csrPEM) {
		return "", fmt.Errorf("%w: original issuance event names another command", ErrIssuanceRequestNotReady)
	}
	if event.Actor == nil {
		return "", nil
	}
	return event.Actor.Subject, nil
}

// CompleteIssuanceRequestForIdentity closes only the first-class request named
// by this exact issuance command. The durable outbox retries a failed completion
// without re-signing, so closing the browser cannot strand an issued request.
func (o *Orchestrator) CompleteIssuanceRequestForIdentity(ctx context.Context, tenantID, identityID, requestKey string) error {
	const prefix = "issuance-request-issue:"
	if !strings.HasPrefix(requestKey, prefix) {
		return nil
	}
	id := strings.TrimPrefix(requestKey, prefix)
	if _, err := uuid.Parse(id); err != nil {
		return nil // Ordinary idempotency keys may share the prefix.
	}
	request, err := o.store.GetIssuanceRequest(ctx, tenantID, id)
	if store.IsNotFound(err) {
		return nil // An ordinary caller's key is not itself a request binding.
	}
	if err != nil {
		return err
	}
	if request.IdentityID != identityID {
		return fmt.Errorf("%w: issuance command names another request identity", ErrIssuanceRequestNotReady)
	}
	if request.Status != issuancerequest.StateApproved && request.Status != issuancerequest.StateIssued {
		return nil // Preserve explicit denial, expiry or withdrawal.
	}
	_, err = o.CompleteIssuanceRequest(ctx, tenantID, id)
	return err
}

// ConfigureTicketIntake records the standing instruction to read the ITSM for
// certificate-request tickets (I3). TokenRef is a reference, never a value.
func (o *Orchestrator) ConfigureTicketIntake(ctx context.Context, tenantID string, in projections.TicketIntakeConfigured) error {
	in.Name = ticketintake.ScheduleName(in.Name)
	in.ReauthorizeOnly = false // derived from the current projected source, never from a caller
	if !ticketintake.ValidScheduleName(in.Name) {
		return errors.New("orchestrator: invalid ticket intake schedule name")
	}
	return o.store.WithProjectionLock(ctx, func(lockCtx context.Context) error {
		if current, found, loadErr := o.store.GetTicketIntakeSchedule(lockCtx, tenantID, in.System, in.Name); loadErr != nil {
			return loadErr
		} else if found {
			// A lost Save response can be retried with a new HTTP key. Reusing the
			// exact instruction leaves the durable sweep and cursor untouched.
			actor, _ := events.ActorFromContext(ctx)
			same := sameTicketIntakeConfig(current, in)
			if same && current.ConfiguredBy == actor.Subject && current.ConfigRevision != "" {
				return nil
			}
			if current.CurrentSweepID != "" && !current.CoverageComplete && !same {
				return ErrTicketIntakeSweepInProgress
			}
			in.ReauthorizeOnly = same
		}
		payload, err := json.Marshal(in)
		if err != nil {
			return err
		}
		_, err = o.emitVersioned(lockCtx, projections.EventTicketIntakeConfigured, tenantID, 2, payload)
		return err
	})
}

func sameTicketIntakeConfig(current store.TicketIntakeSchedule, in projections.TicketIntakeConfigured) bool {
	return current.System == in.System && current.Name == ticketintake.ScheduleName(in.Name) && current.OwnerField == in.OwnerField &&
		current.InstanceURL == in.InstanceURL && current.TokenRef == in.TokenRef &&
		current.SNTable == in.SNTable && current.JiraProject == in.JiraProject && current.Query == in.Query &&
		current.SubjectField == in.SubjectField && current.ProfileField == in.ProfileField &&
		current.RequesterField == in.RequesterField && current.JustificationField == in.JustificationField &&
		current.IntervalSeconds == in.IntervalSeconds && current.Enabled == in.Enabled &&
		current.AllowPrivateEndpoint == in.AllowPrivate && slices.Equal(current.PrivateEgressCIDRs, in.PrivateCIDRs)
}

// DeleteTicketIntakeSchedule retains a removal fact only after its last sweep finished.
func (o *Orchestrator) DeleteTicketIntakeSchedule(ctx context.Context, tenantID, system, name string) error {
	name = ticketintake.ScheduleName(name)
	if !ticketintake.ValidScheduleName(name) {
		return errors.New("orchestrator: invalid ticket intake schedule name")
	}
	return o.store.WithProjectionLock(ctx, func(lockCtx context.Context) error {
		current, found, err := o.store.GetTicketIntakeSchedule(lockCtx, tenantID, system, name)
		if err != nil || !found {
			return err
		}
		if current.CurrentSweepID != "" && !current.CoverageComplete {
			return ErrTicketIntakeSweepInProgress
		}
		pending, err := o.store.HasPendingTicketSyncJob(lockCtx, tenantID, system, name)
		if err != nil {
			return err
		}
		if pending {
			return ErrTicketIntakeSweepInProgress
		}
		body, err := json.Marshal(projections.TicketIntakeDeleted{System: system, Name: name})
		if err != nil {
			return err
		}
		_, err = o.emit(lockCtx, projections.EventTicketIntakeDeleted, tenantID, body)
		return err
	})
}
