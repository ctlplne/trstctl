// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	guuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/credref"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/itsm"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/notify/tenantchannel"
	"trstctl.com/trstctl/internal/notify/ticket"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
	"trstctl.com/trstctl/internal/tenantview"
)

type notificationResponse struct {
	Approval               *approvalNoticeView     `json:"approval,omitempty"`
	Response               *expiryResponse         `json:"response,omitempty"`
	ID                     string                  `json:"id"`
	TenantID               string                  `json:"tenant_id"`
	Destination            string                  `json:"destination"`
	Kind                   string                  `json:"kind,omitempty"`
	IdentityID             string                  `json:"identity_id,omitempty"`
	OperationID            string                  `json:"operation_id,omitempty"`
	CertificateFingerprint string                  `json:"certificate_fingerprint,omitempty"`
	DeploymentReceiptID    string                  `json:"deployment_receipt_id,omitempty"`
	DeploymentRecordedAt   *time.Time              `json:"deployment_recorded_at,omitempty"`
	RotationRunID          string                  `json:"rotation_run_id,omitempty"`
	RenewalJobID           int64                   `json:"renewal_job_id,omitempty"`
	RenewalAttempt         int                     `json:"renewal_attempt,omitempty"`
	CertificateID          string                  `json:"certificate_id,omitempty"`
	Subject                string                  `json:"subject,omitempty"`
	Serial                 string                  `json:"serial,omitempty"`
	NotAfter               *time.Time              `json:"not_after,omitempty"`
	Detail                 string                  `json:"detail,omitempty"`
	Severity               string                  `json:"severity,omitempty"`
	RoutingPolicyID        string                  `json:"routing_policy_id,omitempty"`
	ThresholdDays          *int                    `json:"threshold_days,omitempty"`
	OwnerID                string                  `json:"owner_id,omitempty"`
	OwnerName              string                  `json:"owner_name,omitempty"`
	OwnerEmail             string                  `json:"owner_email,omitempty"`
	EscalationRecipients   []notify.AlertRecipient `json:"escalation_recipients,omitempty"`
	Status                 string                  `json:"status"`
	Attempts               int                     `json:"attempts"`
	WaitingForChannel      bool                    `json:"waiting_for_channel,omitempty"`
	LastError              string                  `json:"last_error,omitempty"`
	FailureChannel         string                  `json:"failure_channel,omitempty"`
	FailureTarget          string                  `json:"failure_target,omitempty"`
	FailureDetail          string                  `json:"failure_detail,omitempty"`
	HasRetryHistory        bool                    `json:"has_retry_history,omitempty"`
	IdempotencyKey         string                  `json:"idempotency_key,omitempty"`
	CreatedAt              time.Time               `json:"created_at"`
	DeliveredAt            *time.Time              `json:"delivered_at,omitempty"`
	ReadAt                 *time.Time              `json:"read_at,omitempty"`
	CertificateRenewed     bool                    `json:"certificate_renewed,omitempty"`
	// Recovered marks a notice whose trouble ended: a failed renewal whose identity was deployed again, or a
	// wrong-certificate alert whose endpoint was then found right:
	// the incident ended, and the notice stays in the history.
	Recovered bool `json:"recovered,omitempty"`
	// SiteClosed marks a warning about a site that was taken out of service.
	SiteClosed bool                           `json:"site_closed,omitempty"`
	Deliveries []notificationDeliveryResponse `json:"deliveries,omitempty"`
}

// Delivery receipts report historical successful channel effects. A missing
// routing source on an older receipt means unknown, never today's policy.
type notificationDeliveryResponse struct {
	ID                  string    `json:"id"`
	Channel             string    `json:"channel"`
	Attempts            int       `json:"attempts"`
	DeliveredAt         time.Time `json:"delivered_at"`
	RoutingSource       string    `json:"routing_source,omitempty"`
	RoutingPolicyID     string    `json:"routing_policy_id,omitempty"`
	RoutingPolicyScope  string    `json:"routing_policy_scope,omitempty"`
	RoutingPolicyDigest string    `json:"routing_policy_digest,omitempty"`
}

type notificationChannelResponse struct {
	testBinding              string // internal destination revision for the outbox, never exposed by the catalog
	ID                       string `json:"id"`
	ChannelType              string `json:"channel_type,omitempty"`
	Label                    string `json:"label"`
	Category                 string `json:"category"`
	Configured               bool   `json:"configured"`
	Enabled                  bool   `json:"enabled"`
	Delivery                 string `json:"delivery"`
	Description              string `json:"description"`
	Source                   string `json:"source,omitempty"`
	EndpointConfigured       bool   `json:"endpoint_configured,omitempty"`
	ServerFallbackConfigured *bool  `json:"server_fallback_configured,omitempty"`
	CredentialRef            string `json:"credential_ref,omitempty"`
	SecretHandling           string `json:"secret_handling,omitempty"`
	// DeliveryProblem is set while the channel has failed three times in a row or has had a
	// notice waiting for five minutes. It leaves with the first delivery.
	DeliveryProblem *notificationChannelProblem `json:"delivery_problem,omitempty"`
	// UpdatedAt is when a workspace channel was last saved. It tells two edits apart also when
	// only the endpoint, which no answer shows, differs.
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
}

// notificationChannelProblem says why a channel does not deliver: the failing step as a closed
// class, the host and port it is set to reach, the receiver's short code, since when, and how many
// notices wait. It never holds an address with its path, a token or an answer body.
type notificationChannelProblem struct {
	Class           string     `json:"class"`
	Target          string     `json:"target,omitempty"`
	Detail          string     `json:"detail,omitempty"`
	Since           time.Time  `json:"since"`
	Failures        int        `json:"failures"`
	Waiting         int        `json:"waiting"`
	LastDeliveredAt *time.Time `json:"last_delivered_at,omitempty"`
}

type notificationChannelList struct {
	Items []notificationChannelResponse `json:"items"`
	// LinksWork says whether the installation knows its public address, so that the links in
	// mails and chat messages are whole addresses. Without it they name the page in words.
	LinksWork bool `json:"links_work"`
}

type notificationChannelRequest struct {
	ID            string `json:"id,omitempty"`
	ChannelType   string `json:"channel_type,omitempty"`
	Label         string `json:"label,omitempty"`
	EndpointURL   string `json:"endpoint_url,omitempty"`
	CredentialRef string `json:"credential_ref,omitempty"`
	Enabled       *bool  `json:"enabled,omitempty"`
}

type notificationRoutingPolicyRequest struct {
	ID                 string              `json:"id,omitempty"`
	Name               string              `json:"name"`
	ScopeKind          string              `json:"scope_kind,omitempty"`
	ScopeRef           string              `json:"scope_ref,omitempty"`
	ChannelsBySeverity map[string][]string `json:"channels_by_severity"`
	DefaultChannels    []string            `json:"default_channels"`
	OwnerRef           string              `json:"owner_ref,omitempty"`
	OwnerEmail         string              `json:"owner_email,omitempty"`
	DigestInterval     int                 `json:"digest_interval_seconds,omitempty"`
	DigestTimezone     string              `json:"digest_timezone,omitempty"`
}

type notificationRoutingPolicyResponse struct {
	ID                 string                            `json:"id"`
	TenantID           string                            `json:"tenant_id"`
	Name               string                            `json:"name"`
	ScopeKind          string                            `json:"scope_kind"`
	ScopeRef           string                            `json:"scope_ref,omitempty"`
	ChannelsBySeverity map[string][]string               `json:"channels_by_severity"`
	DefaultChannels    []string                          `json:"default_channels"`
	OwnerRef           string                            `json:"owner_ref,omitempty"`
	OwnerEmail         string                            `json:"owner_email,omitempty"`
	DigestInterval     int                               `json:"digest_interval_seconds"`
	DigestTimezone     string                            `json:"digest_timezone"`
	DigestPreview      notificationDigestPreviewResponse `json:"digest_preview"`
	CreatedAt          time.Time                         `json:"created_at"`
	UpdatedAt          time.Time                         `json:"updated_at"`
}

type notificationRoutingPreviewResponse struct {
	ResolutionOrder []string                           `json:"resolution_order"`
	Matched         *notificationRoutingPolicyResponse `json:"matched_policy,omitempty"`
	Effective       []string                           `json:"effective_channels"`
	Missing         []string                           `json:"missing_channels"`
	DeliveryReady   bool                               `json:"delivery_ready"`
	Explanation     string                             `json:"explanation"`
}

type notificationRoutingPolicyPreviewResponse struct {
	Capability             string              `json:"capability"`
	Operation              string              `json:"operation"`
	Ready                  bool                `json:"ready"`
	EffectFree             bool                `json:"effect_free"`
	RequestFingerprint     string              `json:"request_fingerprint"`
	Name                   string              `json:"name"`
	ScopeKind              string              `json:"scope_kind"`
	ScopeRef               string              `json:"scope_ref,omitempty"`
	ChannelsBySeverity     map[string][]string `json:"channels_by_severity"`
	DefaultChannels        []string            `json:"default_channels"`
	OwnerRef               string              `json:"owner_ref,omitempty"`
	OwnerEmail             string              `json:"owner_email,omitempty"`
	DigestInterval         int                 `json:"digest_interval_seconds"`
	DigestTimezone         string              `json:"digest_timezone"`
	ConfiguredChannels     []string            `json:"configured_channels"`
	MissingChannels        []string            `json:"missing_channels"`
	Blockers               []string            `json:"blockers"`
	PreviewWrites          []string            `json:"preview_writes"`
	PreviewExternalEffects []string            `json:"preview_external_effects"`
	ExecuteWrites          []string            `json:"execute_writes"`
	ExecuteExternalEffects []string            `json:"execute_external_effects"`
	RecoverySteps          []string            `json:"recovery_steps"`
	VerificationSteps      []string            `json:"verification_steps"`
	SecretDataHandling     string              `json:"secret_data_handling"`
}

type notificationDigestPreviewResponse struct {
	IntervalSeconds int       `json:"interval_seconds"`
	Timezone        string    `json:"timezone"`
	NextRunAt       time.Time `json:"next_run_at"`
}

type notificationChannelTestRequest struct {
	Subject         string `json:"subject,omitempty"`
	Severity        string `json:"severity,omitempty"`
	Detail          string `json:"detail,omitempty"`
	RoutingPolicyID string `json:"routing_policy_id,omitempty"`
	CredentialRef   string `json:"credential_ref,omitempty"`
	OwnerEmail      string `json:"owner_email,omitempty"`
}

type notificationChannelTestResponse struct {
	ChannelID      string    `json:"channel_id"`
	Destination    string    `json:"destination"`
	OutboxID       int64     `json:"outbox_id"`
	Status         string    `json:"status"`
	CredentialRef  string    `json:"credential_ref,omitempty"`
	SecretHandling string    `json:"secret_handling"`
	IdempotencyKey string    `json:"idempotency_key"`
	QueuedAt       time.Time `json:"queued_at"`
}

func (a *API) listNotificationChannels(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	items, err := a.notificationChannelsForTenant(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, notificationChannelList{Items: items, LinksWork: a.consoleOrigin != ""})
}

func (a *API) getNotificationChannel(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	id := canonicalNotificationChannelID(r.PathValue("id"))
	if id == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "notification channel id is required"))
		return
	}
	if a.store != nil {
		row, err := a.store.GetNotificationChannel(r.Context(), tenantID, id)
		if err == nil {
			a.writeJSON(w, http.StatusOK, a.workspaceChannelResponse(row))
			return
		}
		if !store.IsNotFound(err) {
			a.writeError(w, err)
			return
		}
	}
	for _, channel := range notificationChannelCatalog(a.notificationChannels) {
		if channel.ID == id {
			a.writeJSON(w, http.StatusOK, channel)
			return
		}
	}
	a.writeError(w, errStatus(http.StatusNotFound, "notification channel not found"))
}

//trstctl:mutation
func (a *API) createNotificationChannel(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		channel, err := a.decodeNotificationChannelRequest(r, tenantID, "")
		if err != nil {
			return 0, nil, err
		}
		created, err := a.appendNotificationChannelUpsert(ctx, tenantID, channel)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, a.workspaceChannelResponse(created), nil
	})
}

//trstctl:mutation
func (a *API) updateNotificationChannel(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	pathID := canonicalNotificationChannelID(r.PathValue("id"))
	if pathID == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "notification channel id is required"))
		return
	}
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.store == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "notification channel store is not configured")
		}
		existing, err := a.store.GetNotificationChannel(ctx, tenantID, pathID)
		if err != nil {
			return 0, nil, err
		}
		channel, err := a.decodeNotificationChannelRequest(r, tenantID, pathID)
		if err != nil {
			return 0, nil, err
		}
		// C0294: a client that reads a channel and writes it back sends the
		// redacted endpoint it was shown. That keeps the sealed endpoint
		// rather than replacing the webhook URL with its redacted form.
		if len(existing.EndpointURLSealed) > 0 && channel.EndpointURL == existing.EndpointURL {
			full, err := a.notificationChannelEndpoint(ctx, tenantID, existing)
			if err != nil {
				return 0, nil, err
			}
			channel.EndpointURL = full
		}
		updated, err := a.appendNotificationChannelUpsert(ctx, tenantID, channel)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, a.workspaceChannelResponse(updated), nil
	})
}

//trstctl:mutation
func (a *API) deleteNotificationChannel(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := canonicalNotificationChannelID(r.PathValue("id"))
	if id == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "notification channel id is required"))
		return
	}
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.store == nil || a.log == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "notification channel store is not configured")
		}
		if _, err := a.store.GetNotificationChannel(ctx, tenantID, id); err != nil {
			return 0, nil, err
		}
		payload, err := json.Marshal(projections.NotificationChannelDeleted{ID: id})
		if err != nil {
			return 0, nil, err
		}
		ev, err := a.log.Append(ctx, events.Event{
			Type:     projections.EventNotificationChannelDeleted,
			TenantID: tenantID,
			Data:     payload,
		})
		if err != nil {
			return 0, nil, err
		}
		if err := projections.New(a.store).Apply(ctx, ev); err != nil {
			return 0, nil, err
		}
		return http.StatusNoContent, nil, nil
	})
}

func (a *API) decodeNotificationChannelRequest(r *http.Request, tenantID, pathID string) (store.NotificationChannel, error) {
	if a.store == nil || a.log == nil {
		return store.NotificationChannel{}, errStatus(http.StatusServiceUnavailable, "notification channel store is not configured")
	}
	var req notificationChannelRequest
	if err := decodeJSON(r, &req); err != nil {
		return store.NotificationChannel{}, errWithStatus(http.StatusBadRequest, err)
	}
	return notificationChannelFromRequest(tenantID, pathID, req, a.notificationEgress)
}

// notificationChannelFromRequest normalizes and validates one channel
// definition, whether an operator's request or a tenant baseline names it.
func notificationChannelFromRequest(tenantID, pathID string, req notificationChannelRequest, validators ...func(string, string) error) (store.NotificationChannel, error) {
	id := canonicalNotificationChannelID(pathID)
	if id == "" {
		id = canonicalNotificationChannelID(req.ID)
	}
	channelType := canonicalNotificationChannelID(req.ChannelType)
	if channelType == "" {
		channelType = id
	}
	if id == "" {
		return store.NotificationChannel{}, errStatus(http.StatusBadRequest, "notification channel id is required")
	}
	if !notificationChannelFamilySupported(id) || !notificationChannelFamilySupported(channelType) {
		return store.NotificationChannel{}, errStatus(http.StatusBadRequest, "unsupported notification channel")
	}
	if id != channelType {
		return store.NotificationChannel{}, errStatus(http.StatusBadRequest, "notification channel id must match channel_type")
	}
	// A98: email and SMS deliver only through the server's notifications
	// configuration; a tenant row of those families could never deliver.
	if tenantchannel.OperatorOnly(channelType) {
		return store.NotificationChannel{}, errStatus(http.StatusBadRequest, tenantchannel.OperatorOnlyReason(channelType))
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	endpointURL := strings.TrimSpace(req.EndpointURL)
	if enabled && endpointURL == "" {
		return store.NotificationChannel{}, errStatus(http.StatusBadRequest, "endpoint_url is required for enabled notification channels")
	}
	if endpointURL != "" {
		parsed, err := url.Parse(endpointURL)
		if err != nil || parsed.Scheme == "" || parsed.Host == "" {
			return store.NotificationChannel{}, errStatus(http.StatusBadRequest, "endpoint_url must be an absolute URL")
		}
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			return store.NotificationChannel{}, errStatus(http.StatusBadRequest, "endpoint_url must use http or https")
		}
		if parsed.User != nil {
			return store.NotificationChannel{}, errStatus(http.StatusBadRequest, "endpoint_url must not contain userinfo credentials")
		}
		// The operator owns private-address grants. The tenant request carries
		// only the endpoint; the delivery transport checks DNS at dial time.
		validate := func(_ string, endpoint string) error { return netsec.ValidatePublicHTTPSURL(endpoint) }
		if len(validators) > 0 && validators[0] != nil {
			validate = validators[0]
		}
		if err := validate(tenantID, endpointURL); err != nil {
			return store.NotificationChannel{}, errStatus(http.StatusBadRequest, "endpoint_url must be public HTTPS or HTTPS inside an operator-granted private range for this tenant")
		}
	}
	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = notificationChannelDefaultLabel(id)
	}
	if label == "" {
		label = id
	}
	if len(label) > 120 {
		return store.NotificationChannel{}, errStatus(http.StatusBadRequest, "notification channel label must be 120 characters or fewer")
	}
	credentialRef := strings.TrimSpace(req.CredentialRef)
	if credentialRef != "" {
		if _, err := credref.Parse(credentialRef); err != nil {
			return store.NotificationChannel{}, errStatus(http.StatusBadRequest, "credential_ref must name a canonical tenant secret")
		}
	}
	if enabled && (channelType == itsm.ServiceNow || channelType == itsm.Jira) {
		if _, err := ticket.ParseEndpoint(channelType, endpointURL); err != nil {
			return store.NotificationChannel{}, errStatusFrom(http.StatusBadRequest, err)
		}
		if credentialRef == "" {
			return store.NotificationChannel{}, errStatus(http.StatusBadRequest, "credential_ref is required: name the secret that holds the account's token, or user:password")
		}
	}
	return store.NotificationChannel{
		TenantID:      tenantID,
		ID:            id,
		ChannelType:   channelType,
		Label:         label,
		EndpointURL:   endpointURL,
		CredentialRef: credentialRef,
		Enabled:       enabled,
	}, nil
}

func (a *API) appendNotificationChannelUpsert(ctx context.Context, tenantID string, channel store.NotificationChannel) (store.NotificationChannel, error) {
	// A235-L2: the channel sends or keys with this credential; whoever sets
	// it up (an operator, a change set, a baseline) may name only a secret it
	// could read.
	if err := a.requireSecretReferencesRead(ctx, tenantID, "credential_ref", channel.CredentialRef); err != nil {
		return store.NotificationChannel{}, err
	}
	// C0294: the event and the read model carry the endpoint redacted; the
	// full URL travels sealed under the tenant key.
	redacted, sealedEndpoint, err := a.sealNotificationEndpoint(ctx, tenantID, channel)
	if err != nil {
		return store.NotificationChannel{}, err
	}
	payload, err := json.Marshal(projections.NotificationChannelUpserted{
		ID:                channel.ID,
		ChannelType:       channel.ChannelType,
		Label:             channel.Label,
		EndpointURL:       redacted,
		EndpointURLSealed: sealedEndpoint,
		CredentialRef:     channel.CredentialRef,
		Enabled:           channel.Enabled,
	})
	if err != nil {
		return store.NotificationChannel{}, err
	}
	ev, err := a.log.Append(ctx, events.Event{
		Type:     projections.EventNotificationChannelUpserted,
		TenantID: tenantID,
		Data:     payload,
	})
	if err != nil {
		return store.NotificationChannel{}, err
	}
	if err := projections.New(a.store).Apply(ctx, ev); err != nil {
		return store.NotificationChannel{}, err
	}
	return a.store.GetNotificationChannel(ctx, tenantID, channel.ID)
}

// sealNotificationEndpoint seals a channel's endpoint URL under the tenant key
// and returns its redacted form (scheme and host) for the event. With no tenant
// seal configured a Slack or Teams channel is refused, since its webhook URL is
// the credential; other families keep the clear endpoint, which names no secret.
func (a *API) sealNotificationEndpoint(ctx context.Context, tenantID string, channel store.NotificationChannel) (string, []byte, error) {
	endpoint := strings.TrimSpace(channel.EndpointURL)
	if endpoint == "" {
		return "", nil, nil
	}
	aad := notify.EndpointSealAAD(tenantID, channel.ID)
	var sealed []byte
	var err error
	switch {
	case a.secrets != nil:
		sealed, err = a.secrets.seal(ctx, tenantID, []byte(endpoint), aad)
	case a.tenantCrypto != nil:
		err = a.tenantCrypto.WithTenant(ctx, tenantID, func(cipher tenantseal.Cipher) (err error) {
			sealed, err = cipher.Seal([]byte(endpoint), aad)
			return err
		})
	default:
		if notify.EndpointCarriesSecret(channel.ChannelType) {
			return "", nil, errStatus(http.StatusServiceUnavailable, "this server has no tenant seal configured, so a Slack or Teams webhook URL (a credential) cannot be stored; configure the secrets backend first")
		}
		return endpoint, nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	return notify.RedactEndpoint(endpoint), sealed, nil
}

// notificationChannelEndpoint returns a stored channel's full endpoint URL,
// opening the sealed value when the row holds one. A row from before C0294
// holds the clear URL.
func (a *API) notificationChannelEndpoint(ctx context.Context, tenantID string, ch store.NotificationChannel) (string, error) {
	if len(ch.EndpointURLSealed) == 0 {
		return ch.EndpointURL, nil
	}
	aad := notify.EndpointSealAAD(tenantID, ch.ID)
	var plain []byte
	var err error
	switch {
	case a.secrets != nil:
		plain, err = a.secrets.open(ctx, tenantID, ch.EndpointURLSealed, aad)
	case a.tenantCrypto != nil:
		err = a.tenantCrypto.WithTenant(ctx, tenantID, func(cipher tenantseal.Cipher) (err error) {
			plain, err = cipher.Open(ch.EndpointURLSealed, aad)
			return err
		})
	default:
		return "", errors.New("api: tenant cryptographic access is not configured")
	}
	if err != nil {
		return "", err
	}
	defer secret.Wipe(plain)
	return string(plain), nil
}

func (a *API) listNotificationRoutingPolicies(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.store == nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "notification routing policy store is not configured"))
		return
	}
	rows, err := a.store.ListNotificationRoutingPolicies(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]notificationRoutingPolicyResponse, 0, len(rows))
	for _, row := range rows {
		items = append(items, toNotificationRoutingPolicyResponse(row))
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: items})
}

func (a *API) getNotificationRoutingPolicy(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.store == nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "notification routing policy store is not configured"))
		return
	}
	id, err := notificationRoutingPolicyPathID(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	row, err := a.store.GetNotificationRoutingPolicy(r.Context(), tenantID, id)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, toNotificationRoutingPolicyResponse(row))
}

func (a *API) previewNotificationRouting(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.store == nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "notification routing policy store is not configured"))
		return
	}
	selector := store.NotificationRoutingSelector{
		Workspace: strings.TrimSpace(r.URL.Query().Get("workspace")),
		OwnerRef:  strings.TrimSpace(r.URL.Query().Get("owner_ref")),
		AssetRef:  strings.TrimSpace(r.URL.Query().Get("asset_ref")),
	}
	severity, err := normalizeNotificationSeverity(r.URL.Query().Get("severity"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	policy, found, err := a.store.ResolveEffectiveNotificationRoutingPolicy(r.Context(), tenantID, selector)
	if err != nil {
		a.writeError(w, err)
		return
	}
	response := notificationRoutingPreviewResponse{
		ResolutionOrder: []string{"asset", "owner", "workspace", "global"},
		Effective:       []string{},
		Missing:         []string{},
		DeliveryReady:   false,
		Explanation:     "No automatic rule matches this asset. The alert will use the server's explicit fallback, if one exists.",
	}
	if found {
		view := toNotificationRoutingPolicyResponse(policy)
		response.Matched = &view
		route := notify.RoutingPolicy{ChannelsBySeverity: policy.ChannelsBySeverity, DefaultChannels: policy.DefaultChannels}
		response.Effective = append(response.Effective, route.EffectiveAlertChannels(severity)...)
		channels, loadErr := a.notificationChannelsForTenant(r.Context(), tenantID)
		if loadErr != nil {
			a.writeError(w, loadErr)
			return
		}
		ready := make(map[string]bool, len(channels))
		for _, channel := range channels {
			if channel.Configured && channel.Enabled {
				ready[strings.ToLower(strings.TrimSpace(channel.ID))] = true
			}
		}
		for _, name := range response.Effective {
			if !ready[strings.ToLower(strings.TrimSpace(name))] {
				response.Missing = append(response.Missing, name)
			}
		}
		response.DeliveryReady = len(response.Effective) > 0 && len(response.Missing) == 0
		switch {
		case len(response.Effective) == 0:
			response.Explanation = fmt.Sprintf("The %s rule %q does not select any channels for %s alerts. Check the server fallback and delivery receipts.", policy.ScopeKind, policy.Name, severity)
		case !response.DeliveryReady:
			response.Explanation = fmt.Sprintf("The %s rule %q selects a missing or disabled destination for %s alerts. Review the unavailable channels before relying on this rule.", policy.ScopeKind, policy.Name, severity)
		default:
			response.Explanation = fmt.Sprintf("The %s rule %q wins because it is the most specific match. All destinations selected for %s alerts are configured. Check the receipts to verify delivery.", policy.ScopeKind, policy.Name, severity)
		}
	}
	a.writeJSON(w, http.StatusOK, response)
}

// previewNotificationRoutingPolicy validates and normalizes the exact draft
// the operator is looking at. It neither appends the policy event nor queues a
// channel test, so clients can review the real plan before the mutation.
func (a *API) previewNotificationRoutingPolicy(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	policy, err := a.decodeNotificationRoutingPolicyRequest(r, tenantID, "")
	if err != nil {
		a.writeError(w, err)
		return
	}
	configured, missing, err := a.notificationRoutingPolicyReadiness(r.Context(), tenantID, policy)
	if err != nil {
		a.writeError(w, err)
		return
	}
	blockers := make([]string, 0, 1)
	if len(missing) > 0 {
		blockers = append(blockers, "Configure and enable every requested channel before saving this automatic route: "+strings.Join(missing, ", ")+".")
	}
	fingerprint, err := notificationRoutingPolicyFingerprint(policy)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, notificationRoutingPolicyPreviewResponse{
		Capability: "F29", Operation: "save_notification_routing_policy", Ready: len(blockers) == 0, EffectFree: true,
		RequestFingerprint: "sha256:" + fingerprint,
		Name:               policy.Name, ScopeKind: policy.ScopeKind, ScopeRef: policy.ScopeRef,
		ChannelsBySeverity: policy.ChannelsBySeverity, DefaultChannels: policy.DefaultChannels,
		OwnerRef: policy.OwnerRef, OwnerEmail: policy.OwnerEmail,
		DigestInterval: policy.DigestInterval, DigestTimezone: policy.DigestTimezone,
		ConfiguredChannels: configured, MissingChannels: missing, Blockers: blockers,
		PreviewWrites: []string{}, PreviewExternalEffects: []string{},
		ExecuteWrites: []string{
			"Append one tenant-scoped notification.routing_policy.upserted source event.",
			"Project that event into the tenant notification routing read model.",
		},
		ExecuteExternalEffects: []string{},
		RecoverySteps: []string{
			"Update or delete the routing policy through its idempotent API, then preview the effective route again.",
			"If a delivery exhausts its bounded retries, inspect the dead-letter row and requeue it only after correcting the channel.",
		},
		VerificationSteps: []string{
			"Read the saved policy and preview the effective asset-to-owner-to-workspace-to-global route.",
			"Queue a redacted channel test, then verify the outbox delivery result or dead-letter evidence.",
		},
		SecretDataHandling: "Routing policies contain channel identifiers and owner metadata, never channel credential values. Channel tests retain only redacted credential-reference evidence.",
	})
}

func notificationRoutingPolicyChannels(policy store.NotificationRoutingPolicy) []string {
	seen := make(map[string]bool)
	for _, channelID := range policy.DefaultChannels {
		seen[channelID] = true
	}
	for _, channels := range policy.ChannelsBySeverity {
		for _, channelID := range channels {
			seen[channelID] = true
		}
	}
	out := make([]string, 0, len(seen))
	for channelID := range seen {
		out = append(out, channelID)
	}
	sort.Strings(out)
	return out
}

func (a *API) notificationRoutingPolicyReadiness(ctx context.Context, tenantID string, policy store.NotificationRoutingPolicy) ([]string, []string, error) {
	channels, err := a.notificationChannelsForTenant(ctx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	configured := make([]string, 0, len(channels))
	ready := make(map[string]bool, len(channels))
	for _, channel := range channels {
		if !channel.Configured || !channel.Enabled {
			continue
		}
		configured = append(configured, channel.ID)
		ready[channel.ID] = true
	}
	sort.Strings(configured)
	requested := notificationRoutingPolicyChannels(policy)
	missing := make([]string, 0, len(requested))
	for _, channelID := range requested {
		if !ready[channelID] {
			missing = append(missing, channelID)
		}
	}
	return configured, missing, nil
}

func (a *API) requireNotificationRoutingPolicyReady(ctx context.Context, tenantID string, policy store.NotificationRoutingPolicy) error {
	_, missing, err := a.notificationRoutingPolicyReadiness(ctx, tenantID, policy)
	if err != nil {
		return err
	}
	if len(missing) > 0 {
		return errStatus(http.StatusConflict, "configure and enable every requested notification channel before saving this route: "+strings.Join(missing, ", "))
	}
	return nil
}

func notificationRoutingPolicyFingerprint(policy store.NotificationRoutingPolicy) (string, error) {
	normalized := struct {
		Name               string              `json:"name"`
		ScopeKind          string              `json:"scope_kind"`
		ScopeRef           string              `json:"scope_ref,omitempty"`
		ChannelsBySeverity map[string][]string `json:"channels_by_severity"`
		DefaultChannels    []string            `json:"default_channels"`
		OwnerRef           string              `json:"owner_ref,omitempty"`
		OwnerEmail         string              `json:"owner_email,omitempty"`
		DigestInterval     int                 `json:"digest_interval_seconds"`
		DigestTimezone     string              `json:"digest_timezone"`
	}{
		Name: policy.Name, ScopeKind: policy.ScopeKind, ScopeRef: policy.ScopeRef,
		ChannelsBySeverity: policy.ChannelsBySeverity, DefaultChannels: policy.DefaultChannels,
		OwnerRef: policy.OwnerRef, OwnerEmail: policy.OwnerEmail,
		DigestInterval: policy.DigestInterval, DigestTimezone: policy.DigestTimezone,
	}
	encoded, err := json.Marshal(normalized)
	if err != nil {
		return "", err
	}
	return crypto.SHA256Hex(encoded), nil
}

//trstctl:mutation
func (a *API) createNotificationRoutingPolicy(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		policy, err := a.decodeNotificationRoutingPolicyRequest(r, tenantID, "")
		if err != nil {
			return 0, nil, err
		}
		if err := a.requireNotificationRoutingPolicyReady(ctx, tenantID, policy); err != nil {
			return 0, nil, err
		}
		created, err := a.appendNotificationRoutingPolicyUpsert(ctx, tenantID, policy)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, toNotificationRoutingPolicyResponse(created), nil
	})
}

//trstctl:mutation
func (a *API) updateNotificationRoutingPolicy(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	pathID, err := notificationRoutingPolicyPathID(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.store == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "notification routing policy store is not configured")
		}
		if _, err := a.store.GetNotificationRoutingPolicy(ctx, tenantID, pathID); err != nil {
			return 0, nil, err
		}
		policy, err := a.decodeNotificationRoutingPolicyRequest(r, tenantID, pathID)
		if err != nil {
			return 0, nil, err
		}
		if err := a.requireNotificationRoutingPolicyReady(ctx, tenantID, policy); err != nil {
			return 0, nil, err
		}
		updated, err := a.appendNotificationRoutingPolicyUpsert(ctx, tenantID, policy)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, toNotificationRoutingPolicyResponse(updated), nil
	})
}

//trstctl:mutation
func (a *API) deleteNotificationRoutingPolicy(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id, err := notificationRoutingPolicyPathID(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.store == nil || a.log == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "notification routing policy store is not configured")
		}
		if _, err := a.store.GetNotificationRoutingPolicy(ctx, tenantID, id); err != nil {
			return 0, nil, err
		}
		payload, err := json.Marshal(projections.NotificationRoutingPolicyDeleted{ID: id})
		if err != nil {
			return 0, nil, err
		}
		ev, err := a.log.Append(ctx, events.Event{
			Type:     projections.EventNotificationRoutingPolicyDeleted,
			TenantID: tenantID,
			Data:     payload,
		})
		if err != nil {
			return 0, nil, err
		}
		if err := projections.New(a.store).Apply(ctx, ev); err != nil {
			return 0, nil, err
		}
		return http.StatusNoContent, nil, nil
	})
}

const (
	notificationTestSubjectMax = 200
	notificationTestDetailMax  = 2000
)

//trstctl:mutation
func (a *API) testNotificationChannel(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	channelID := strings.TrimSpace(r.PathValue("id"))
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	var req notificationChannelTestRequest
	if err := decodeOptionalJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	severity, err := normalizeNotificationSeverity(req.Severity)
	if err != nil {
		a.writeError(w, err)
		return
	}
	subject := strings.TrimSpace(req.Subject)
	if subject == "" {
		subject = "Notification channel test"
	}
	detail := strings.TrimSpace(req.Detail)
	if detail == "" {
		detail = "Operator-requested notification channel test"
	}
	if len(subject) > notificationTestSubjectMax || len(detail) > notificationTestDetailMax {
		a.writeError(w, errStatus(http.StatusBadRequest, "notification test subject or detail is too long"))
		return
	}
	routingPolicyID := strings.TrimSpace(req.RoutingPolicyID)
	if routingPolicyID != "" {
		if _, err := guuid.Parse(routingPolicyID); err != nil {
			a.writeError(w, errStatus(http.StatusBadRequest, "routing_policy_id must be a UUID"))
			return
		}
	}
	ownerEmail := strings.TrimSpace(req.OwnerEmail)
	credentialRef := strings.TrimSpace(req.CredentialRef)
	binding, err := notificationChannelTestBinding(principal, r.Method, r.URL.EscapedPath(), channelID, severity, subject, detail, routingPolicyID, ownerEmail, credentialRef)
	if err != nil {
		a.writeError(w, err)
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	operationID := "notification.test:" + crypto.SHA256Hex([]byte(tenantID+"\x00"+idempotencyKey))
	// Consult the event-sourced authority before the bounded API recorder claims
	// the raw key. Otherwise a hostile changed replay after recorder GC could leave
	// a new bound cache row that temporarily poisons the legitimate command.
	if _, _, err := a.notificationChannelTestReplay(r.Context(), tenantID, operationID, channelID, binding, idempotencyKey); err != nil {
		a.writeError(w, err)
		return
	}
	a.mutateDurableBound(w, r, idempotencyKey, binding, func(ctx context.Context, tenantID string) (int, any, error) {
		if replay, found, err := a.notificationChannelTestReplay(ctx, tenantID, operationID, channelID, binding, idempotencyKey); err != nil {
			return 0, nil, err
		} else if found {
			return http.StatusAccepted, replay, nil
		}
		channel, operatorSink, err := a.notificationChannelForTestSource(ctx, tenantID, channelID)
		if err != nil {
			return 0, nil, err
		}
		alertSubject, alertDetail := subject, detail
		if operatorSink {
			// The operator sink is shared by every tenant: label the sender so
			// tenant-chosen text cannot pass as an operator message.
			label := "[tenant " + tenantID + " test by " + principal + "] "
			alertSubject, alertDetail = label+subject, label+detail
		}
		if a.store == nil || a.log == nil || a.notificationOutbox == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "notification test outbox is not configured")
		}
		configuredCredential := firstNonEmpty(credentialRef, channel.CredentialRef)
		alert := notify.Alert{
			Kind:                 notify.KindNotificationChannelTest,
			TenantID:             tenantID,
			OperationID:          operationID,
			RequestBinding:       binding,
			CredentialConfigured: strings.TrimSpace(configuredCredential) != "",
			Subject:              alertSubject,
			Detail:               alertDetail,
			Severity:             severity,
			RoutingPolicyID:      routingPolicyID,
			TargetChannel:        channel.ID,
			TestChannelBinding:   channel.testBinding,
			OwnerEmail:           ownerEmail,
		}
		payload, err := json.Marshal(alert)
		if err != nil {
			return 0, nil, err
		}
		command, err := json.Marshal(projections.NotificationTestQueued{
			ID: operationID, RequestBinding: binding, ChannelID: channel.ID,
			Destination:          notify.DestinationTest,
			EffectLane:           notify.DestinationTest + ":channel:" + channel.ID,
			CredentialConfigured: alert.CredentialConfigured,
			Payload:              append(json.RawMessage(nil), payload...),
		})
		if err != nil {
			return 0, nil, err
		}
		ev, err := a.log.Append(ctx, events.Event{
			ID:       "notification.test.queued:" + strings.TrimPrefix(operationID, "notification.test:"),
			Type:     projections.EventNotificationTestQueued,
			TenantID: tenantID,
			Data:     command,
		})
		if err != nil {
			return 0, nil, err
		}
		if err := projections.New(a.store).Apply(ctx, ev); err != nil {
			if errors.Is(err, store.ErrIdempotencyConflict) {
				return 0, nil, orchestrator.ErrIdempotencyConflict
			}
			return 0, nil, err
		}
		authoritative, err := a.store.GetNotificationTestOperation(ctx, tenantID, operationID)
		if err != nil {
			return 0, nil, err
		}
		if !crypto.ConstantTimeEqual([]byte(authoritative.RequestBinding), []byte(binding)) {
			return 0, nil, orchestrator.ErrIdempotencyConflict
		}
		return http.StatusAccepted, notificationChannelTestOperationResponse(authoritative, idempotencyKey), nil
	})
}

func (a *API) notificationChannelTestReplay(ctx context.Context, tenantID, operationID, channelID, binding, rawKey string) (notificationChannelTestResponse, bool, error) {
	if a.store == nil {
		return notificationChannelTestResponse{}, false, nil
	}
	op, err := a.store.GetNotificationTestOperation(ctx, tenantID, operationID)
	if errors.Is(err, pgx.ErrNoRows) {
		return notificationChannelTestResponse{}, false, nil
	}
	if err != nil {
		return notificationChannelTestResponse{}, false, err
	}
	if op.ID != operationID || op.Destination != notify.DestinationTest ||
		op.ChannelID != channelID ||
		!crypto.ConstantTimeEqual([]byte(op.RequestBinding), []byte(binding)) {
		return notificationChannelTestResponse{}, false, errStatus(http.StatusConflict, "Idempotency-Key was already used for a different authenticated notification command")
	}
	return notificationChannelTestOperationResponse(op, rawKey), true, nil
}

func notificationChannelTestOperationResponse(op store.NotificationTestOperation, rawKey string) notificationChannelTestResponse {
	credentialRef := ""
	if op.CredentialConfigured {
		credentialRef = "redacted"
	}
	return notificationChannelTestResponse{ // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)
		ChannelID: op.ChannelID, Destination: op.Destination, OutboxID: tenantview.MaskID(op.TenantID, tenantview.OutboxID, op.OutboxID),
		Status: "queued", CredentialRef: credentialRef,
		SecretHandling: "credential reference redacted; tenant channel endpoint metadata is read only by the delivery worker",
		IdempotencyKey: rawKey, QueuedAt: op.QueuedAt.UTC(),
	}
}

func notificationChannelTestBinding(principal, method, path, channelID, severity, subject, detail, routingPolicyID, ownerEmail, credentialRef string) (string, error) {
	command := struct {
		Operation       string `json:"operation"`
		Principal       string `json:"principal"`
		Method          string `json:"method"`
		Path            string `json:"path"`
		ChannelID       string `json:"channel_id"`
		Severity        string `json:"severity"`
		Subject         string `json:"subject"`
		Detail          string `json:"detail"`
		RoutingPolicyID string `json:"routing_policy_id"`
		OwnerEmail      string `json:"owner_email"`
		CredentialRef   string `json:"credential_ref"`
	}{
		Operation: "notification.channel_test", Principal: principal,
		Method: method, Path: path, ChannelID: channelID, Severity: severity,
		Subject: subject, Detail: detail, RoutingPolicyID: routingPolicyID, OwnerEmail: ownerEmail,
		CredentialRef: credentialRef,
	}
	encoded, err := json.Marshal(command)
	if err != nil {
		return "", err
	}
	defer secret.Wipe(encoded)
	return crypto.SHA256Hex(encoded), nil
}

func (a *API) listNotifications(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.store == nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "notification inbox is not configured"))
		return
	}
	include := r.URL.Query()["include_next_reply"]
	if len(include) > 1 || (len(include) == 1 && include[0] != "true" && include[0] != "false") {
		a.writeError(w, errStatus(http.StatusBadRequest, "include_next_reply must be true or false and supplied once"))
		return
	}
	limit, after, status, err := notificationPageParams(r, tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	expiryCase := strings.TrimSpace(r.URL.Query().Get("expiry_case"))
	if expiryCase != "" {
		parsed, err := guuid.Parse(expiryCase)
		if err != nil || parsed.String() != strings.ToLower(expiryCase) {
			a.writeError(w, errStatus(http.StatusBadRequest, "expiry_case must be a certificate id"))
			return
		}
		expiryCase = parsed.String()
	}
	rows, err := a.store.ListNotificationOutboxCasePage(r.Context(), tenantID, after, limit, status, r.URL.Query().Get("order") == "desc", expiryCase)
	if err != nil {
		a.writeError(w, err)
		return
	}
	views, err := a.approvalNoticeViews(r, tenantID, rows)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]notificationResponse, 0, len(rows))
	for _, row := range rows {
		if otherPersonsDeliveryFailure(r.Context(), row) {
			continue
		}
		items = append(items, a.sayNoticeCertificate(r.Context(), noticeResponse(r.Context(), row, views[row.ID])))
	}
	if err := a.nameNoticeOwners(r.Context(), tenantID, items); err != nil {
		a.writeError(w, err)
		return
	}
	next := ""
	if len(rows) == limit {
		next = encodeNotificationCursor(tenantID, rows[len(rows)-1].ID)
	}
	var page struct {
		listResponse
		NextReply *notificationResponse `json:"next_reply,omitempty"`
	}
	page.listResponse = listResponse{Items: items, NextCursor: next}
	if len(include) == 1 && include[0] == "true" {
		page.NextReply, err = a.nextExpiryReply(r.Context(), tenantID)
		if err != nil {
			a.writeError(w, err)
			return
		}
	}
	a.writeJSON(w, http.StatusOK, page)
}

func (a *API) getNotification(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.store == nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "notification inbox is not configured"))
		return
	}
	id, err := notificationPathID(r, tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	row, err := a.store.GetNotificationOutbox(r.Context(), tenantID, id)
	if err == nil && otherPersonsDeliveryFailure(r.Context(), row) {
		err = errStatus(http.StatusNotFound, "notification was not found")
	}
	if err != nil {
		a.writeError(w, err)
		return
	}
	receipts, err := a.store.ListNotificationDeliveryReceipts(r.Context(), tenantID, row.Destination,
		crypto.SHA256Hex([]byte(row.IdempotencyKey)), crypto.SHA256Hex(row.Payload))
	if err != nil {
		a.writeError(w, err)
		return
	}
	views, err := a.approvalNoticeViews(r, tenantID, []store.NotificationOutboxRecord{row})
	if err != nil {
		a.writeError(w, err)
		return
	}
	response := a.sayNoticeCertificate(r.Context(), noticeResponse(r.Context(), row, views[row.ID]))
	named := []notificationResponse{response}
	if err := a.nameNoticeOwners(r.Context(), tenantID, named); err != nil {
		a.writeError(w, err)
		return
	}
	response = named[0]
	include := r.URL.Query()["include_renewal_path"]
	if len(include) > 1 || (len(include) == 1 && include[0] != "true" && include[0] != "false") {
		a.writeError(w, errStatus(http.StatusBadRequest, "include_renewal_path must be true or false and supplied once"))
		return
	}
	if len(include) == 1 && include[0] == "true" {
		if err := a.addExpiryRenewalPath(r, tenantID, id, &response); err != nil {
			a.writeError(w, err)
			return
		}
	}
	for _, receipt := range receipts {
		response.Deliveries = append(response.Deliveries, notificationDeliveryResponse{
			ID: receipt.ID, Channel: receipt.Channel, Attempts: receipt.Attempts, DeliveredAt: receipt.DeliveredAt,
			RoutingSource: receipt.RoutingSource, RoutingPolicyID: receipt.RoutingPolicyID,
			RoutingPolicyScope: receipt.RoutingPolicyScope, RoutingPolicyDigest: receipt.RoutingPolicyDigest,
		})
	}
	a.writeJSON(w, http.StatusOK, response)
}

//trstctl:mutation
func (a *API) markNotificationRead(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	tenantID, _ := a.tenant(r)
	id, err := notificationPathID(r, tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.store == nil || a.log == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "notification inbox is not configured")
		}
		if _, err := a.store.GetNotificationOutbox(ctx, tenantID, id); err != nil {
			return 0, nil, err
		}
		readAt := time.Now().UTC()
		payload, err := json.Marshal(projections.NotificationRead{OutboxRef: projections.EventOutboxRef(tenantID, id), ReadAt: readAt})
		if err != nil {
			return 0, nil, err
		}
		ev, err := a.log.Append(ctx, events.Event{
			Type:          projections.EventNotificationRead,
			TenantID:      tenantID,
			SchemaVersion: projections.NotificationReadRefSchemaVersion,
			Data:          payload,
		})
		if err != nil {
			return 0, nil, err
		}
		if err := projections.New(a.store).Apply(ctx, ev); err != nil {
			return 0, nil, err
		}
		row, err := a.store.GetNotificationOutbox(ctx, tenantID, id)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, responseForCaller(ctx, row), nil
	})
}

//trstctl:mutation
func (a *API) requeueNotification(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	tenantID, _ := a.tenant(r)
	id, err := notificationPathID(r, tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.store == nil || a.orch == nil || a.log == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "notification inbox is not configured")
		}
		target, err := a.store.GetNotificationOutbox(ctx, tenantID, id)
		if err != nil {
			return 0, nil, err
		}
		if target.SiteClosed && target.DeliveredAt == nil {
			return 0, nil, errStatus(http.StatusConflict, store.ErrNotificationSiteClosed.Error())
		}
		if target.Destination == notify.DestinationApproval {
			link, parseErr := notify.ParseApprovalLink(tenantID, target.IdempotencyKey, target.Payload)
			if parseErr != nil {
				return 0, nil, errStatus(http.StatusConflict, notify.ErrApprovalInactive.Error())
			}
			if link.ID != "" {
				views, err := a.approvalNoticeViews(r, tenantID, []store.NotificationOutboxRecord{target})
				if err != nil {
					return 0, nil, err
				}
				if views[id] == nil {
					return 0, nil, errStatus(http.StatusForbidden, "Review access to this approval request is required to retry delivery.")
				}
			}
		}
		if err := a.orch.RetryNotification(ctx, tenantID, id, idempotencyKey); err != nil {
			if events.IsBrokerUnavailable(err) {
				return 0, nil, &apiError{status: http.StatusServiceUnavailable, detail: "Could not confirm retry history. Refresh the alert and check its delivery receipts before retrying.", cause: err}
			}
			if errors.Is(err, notify.ErrApprovalInactive) {
				return 0, nil, errStatus(http.StatusConflict, notify.ErrApprovalInactive.Error())
			}
			if errors.Is(err, store.ErrExpiryReopeningInactive) {
				return 0, nil, errStatus(http.StatusConflict, store.ErrExpiryReopeningInactive.Error())
			}
			if errors.Is(err, store.ErrNotificationSiteClosed) {
				return 0, nil, errStatus(http.StatusConflict, store.ErrNotificationSiteClosed.Error())
			}
			if errors.Is(err, store.ErrNotificationTestChanged) {
				return 0, nil, errStatus(http.StatusConflict, store.ErrNotificationTestChanged.Error())
			}
			if errors.Is(err, store.ErrNotificationAlreadyProcessing) || errors.Is(err, store.ErrNotificationNotDead) {
				return 0, nil, errStatusFrom(http.StatusConflict, err)
			}
			return 0, nil, err
		}
		row, err := a.store.GetNotificationOutbox(ctx, tenantID, id)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, responseForCaller(ctx, row), nil
	})
}

func (a *API) decodeNotificationRoutingPolicyRequest(r *http.Request, tenantID, pathID string) (store.NotificationRoutingPolicy, error) {
	if a.store == nil || a.log == nil {
		return store.NotificationRoutingPolicy{}, errStatus(http.StatusServiceUnavailable, "notification routing policy store is not configured")
	}
	var req notificationRoutingPolicyRequest
	if err := decodeJSON(r, &req); err != nil {
		return store.NotificationRoutingPolicy{}, errWithStatus(http.StatusBadRequest, err)
	}
	id := strings.TrimSpace(pathID)
	if id == "" {
		id = strings.TrimSpace(req.ID)
	}
	if id == "" {
		id = guuid.NewString()
	}
	if _, err := guuid.Parse(id); err != nil {
		return store.NotificationRoutingPolicy{}, errStatus(http.StatusBadRequest, "notification routing policy id must be a UUID")
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return store.NotificationRoutingPolicy{}, errStatus(http.StatusBadRequest, "notification routing policy name is required")
	}
	if len(name) > 120 {
		return store.NotificationRoutingPolicy{}, errStatus(http.StatusBadRequest, "notification routing policy name must be 120 characters or fewer")
	}
	supported := a.supportedNotificationChannels()
	matrix := make(map[string][]string, len(req.ChannelsBySeverity))
	for severity, channels := range req.ChannelsBySeverity {
		canonical, err := normalizeNotificationSeverity(severity)
		if err != nil {
			return store.NotificationRoutingPolicy{}, err
		}
		normalized, err := normalizeRoutingChannels(channels, supported)
		if err != nil {
			return store.NotificationRoutingPolicy{}, err
		}
		if len(normalized) > 0 {
			matrix[canonical] = normalized
		}
	}
	defaults, err := normalizeRoutingChannels(req.DefaultChannels, supported)
	if err != nil {
		return store.NotificationRoutingPolicy{}, err
	}
	if len(matrix) == 0 && len(defaults) == 0 {
		return store.NotificationRoutingPolicy{}, errStatus(http.StatusBadRequest, "notification routing policy requires at least one channel")
	}
	ownerEmail := strings.TrimSpace(req.OwnerEmail)
	if ownerEmail != "" && strings.ContainsAny(ownerEmail, " \t\r\n") {
		return store.NotificationRoutingPolicy{}, errStatus(http.StatusBadRequest, "owner_email must be one email-like token")
	}
	interval := req.DigestInterval
	if interval == 0 {
		interval = 86400
	}
	if interval < 3600 || interval > 604800 {
		return store.NotificationRoutingPolicy{}, errStatus(http.StatusBadRequest, "digest_interval_seconds must be between 3600 and 604800")
	}
	timezone := strings.TrimSpace(req.DigestTimezone)
	if timezone == "" {
		timezone = "UTC"
	}
	if _, err := time.LoadLocation(timezone); err != nil {
		return store.NotificationRoutingPolicy{}, errStatus(http.StatusBadRequest, "digest_timezone must be a valid time zone")
	}
	scopeKind := strings.ToLower(strings.TrimSpace(req.ScopeKind))
	if scopeKind == "" {
		scopeKind = "manual"
	}
	scopeRef := strings.TrimSpace(req.ScopeRef)
	switch scopeKind {
	case "manual", "global":
		if scopeRef != "" {
			return store.NotificationRoutingPolicy{}, errStatus(http.StatusBadRequest, "manual and global routing policies cannot have scope_ref")
		}
	case "workspace":
		if !supportedNotificationWorkspace(scopeRef) {
			return store.NotificationRoutingPolicy{}, errStatus(http.StatusBadRequest, "workspace scope_ref must name one served workspace")
		}
	case "owner":
		if !strings.HasPrefix(scopeRef, "owner/") || len(scopeRef) <= len("owner/") {
			return store.NotificationRoutingPolicy{}, errStatus(http.StatusBadRequest, "owner scope_ref must use owner/<id>")
		}
	case "asset":
		if !strings.Contains(scopeRef, "/") || strings.HasSuffix(scopeRef, "/") {
			return store.NotificationRoutingPolicy{}, errStatus(http.StatusBadRequest, "asset scope_ref must use kind/<id>")
		}
	default:
		return store.NotificationRoutingPolicy{}, errStatus(http.StatusBadRequest, "scope_kind must be manual, global, workspace, owner, or asset")
	}
	return store.NotificationRoutingPolicy{
		ID:                 id,
		TenantID:           tenantID,
		Name:               name,
		ScopeKind:          scopeKind,
		ScopeRef:           scopeRef,
		ChannelsBySeverity: matrix,
		DefaultChannels:    defaults,
		OwnerRef:           strings.TrimSpace(req.OwnerRef),
		OwnerEmail:         ownerEmail,
		DigestInterval:     interval,
		DigestTimezone:     timezone,
	}, nil
}

func (a *API) appendNotificationRoutingPolicyUpsert(ctx context.Context, tenantID string, policy store.NotificationRoutingPolicy) (store.NotificationRoutingPolicy, error) {
	payload, err := json.Marshal(projections.NotificationRoutingPolicyUpserted{
		ID:                 policy.ID,
		Name:               policy.Name,
		ScopeKind:          policy.ScopeKind,
		ScopeRef:           policy.ScopeRef,
		ChannelsBySeverity: policy.ChannelsBySeverity,
		DefaultChannels:    policy.DefaultChannels,
		OwnerRef:           policy.OwnerRef,
		OwnerEmail:         policy.OwnerEmail,
		DigestInterval:     policy.DigestInterval,
		DigestTimezone:     policy.DigestTimezone,
	})
	if err != nil {
		return store.NotificationRoutingPolicy{}, err
	}
	// LS-1: a name, or a scope other than manual, another of the tenant's
	// policies holds is refused before anything is appended; its projection
	// would meet the policy's unique index only after the event was in the
	// log. The projection lock spans the checks, the append and its
	// projection, and writeError answers a refusal as a 409.
	if err := a.store.WithProjectionLock(ctx, func(ctx context.Context) error {
		if err := a.store.EnsureTenantNameAvailable(ctx, "notification_routing_policies", tenantID, policy.ID, policy.Name); err != nil {
			return err
		}
		if err := a.store.EnsureNotificationRoutingScopeAvailable(ctx, tenantID, policy.ID, policy.ScopeKind, policy.ScopeRef); err != nil {
			return err
		}
		ev, err := a.log.Append(ctx, events.Event{
			Type:     projections.EventNotificationRoutingPolicyUpserted,
			TenantID: tenantID,
			Data:     payload,
		})
		if err != nil {
			return err
		}
		return projections.New(a.store).Apply(ctx, ev)
	}); err != nil {
		return store.NotificationRoutingPolicy{}, err
	}
	return a.store.GetNotificationRoutingPolicy(ctx, tenantID, policy.ID)
}

func (a *API) notificationChannelsForTenant(ctx context.Context, tenantID string) ([]notificationChannelResponse, error) {
	items, err := a.notificationChannelsWithRows(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if a.store == nil {
		return items, nil
	}
	health, err := a.store.NotificationChannelHealth(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return withChannelProblems(items, health, time.Now()), nil
}

// Notifications wait at most this long for a channel before Home says the channel delivers nothing.
const (
	channelProblemFailures = 3
	channelProblemWait     = 5 * time.Minute
)

// withChannelProblems marks the channels that have failed three times in a row or that have had a
// notice waiting for five minutes.
func withChannelProblems(items []notificationChannelResponse, health []store.NotificationChannelHealth, now time.Time) []notificationChannelResponse {
	for _, h := range health {
		if h.Failures < channelProblemFailures && now.Sub(h.Since) < channelProblemWait {
			continue
		}
		for i := range items {
			if items[i].ID != canonicalNotificationChannelID(h.Channel) {
				continue
			}
			items[i].DeliveryProblem = &notificationChannelProblem{Class: store.NotificationFailureClass(h.Class), Target: h.Target, Detail: h.Detail,
				Since: h.Since, Failures: h.Failures, Waiting: h.Waiting, LastDeliveredAt: h.LastDeliveredAt}
		}
	}
	return items
}

func (a *API) notificationChannelsWithRows(ctx context.Context, tenantID string) ([]notificationChannelResponse, error) {
	items := notificationChannelCatalog(a.notificationChannels)
	if a.store == nil {
		return items, nil
	}
	rows, err := a.store.ListNotificationChannels(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]int, len(items)+len(rows))
	for i := range items {
		byID[items[i].ID] = i
	}
	for _, row := range rows {
		response := a.workspaceChannelResponse(row)
		if idx, ok := byID[response.ID]; ok {
			items[idx] = response
			continue
		}
		byID[response.ID] = len(items)
		items = append(items, response)
	}
	return items, nil
}

func (a *API) supportedNotificationChannels() map[string]bool {
	out := map[string]bool{}
	for _, channel := range notificationChannelCatalog(a.notificationChannels) {
		out[channel.ID] = true
	}
	return out
}

func (a *API) notificationChannelForTest(ctx context.Context, tenantID, raw string) (notificationChannelResponse, error) {
	ch, _, err := a.notificationChannelForTestSource(ctx, tenantID, raw)
	return ch, err
}

// notificationChannelForTestSource resolves a test target and reports whether it
// is a deployment-wide operator channel rather than the tenant's own row, whose
// sink other tenants and the operator share (C0303).
func (a *API) notificationChannelForTestSource(ctx context.Context, tenantID, raw string) (notificationChannelResponse, bool, error) {
	id := canonicalNotificationChannelID(raw)
	if id == "" {
		return notificationChannelResponse{}, false, errStatus(http.StatusBadRequest, "notification channel id is required")
	}
	if a.store != nil {
		row, err := a.store.GetNotificationChannel(ctx, tenantID, id)
		if err == nil {
			ch := toNotificationChannelResponse(row)
			if !ch.Configured {
				return notificationChannelResponse{}, false, errStatus(http.StatusConflict, "notification channel is disabled")
			}
			ch.testBinding = notify.WorkspaceChannelBinding(row)
			return ch, false, nil
		}
		if !store.IsNotFound(err) {
			return notificationChannelResponse{}, false, err
		}
	}
	for _, channel := range notificationChannelCatalog(a.notificationChannels) {
		if channel.ID != id {
			continue
		}
		if !channel.Configured {
			return notificationChannelResponse{}, false, errStatus(http.StatusConflict, "notification channel is supported but not configured")
		}
		channel.testBinding = a.notificationTestBindings.For(channel.ID)
		return channel, true, nil
	}
	return notificationChannelResponse{}, false, errStatus(http.StatusBadRequest, "unsupported notification channel")
}

// WithNotificationTestBindings pins queued tests to the same server
// configuration that the outbox worker will check before delivery.
func WithNotificationTestBindings(bindings notify.ChannelTestBindings) Option {
	return func(c *config) { c.notificationTestBindings = bindings }
}

// workspaceChannelResponse describes what deletion would uncover. Keep
// server credentials and addresses private even when disclosing a fallback.
func (a *API) workspaceChannelResponse(ch store.NotificationChannel) notificationChannelResponse {
	view := toNotificationChannelResponse(ch)
	configured := false
	for _, name := range a.notificationChannels {
		if canonicalNotificationChannelID(name) == view.ID {
			configured = true
			break
		}
	}
	view.ServerFallbackConfigured = &configured
	return view
}

func toNotificationChannelResponse(ch store.NotificationChannel) notificationChannelResponse {
	id := canonicalNotificationChannelID(ch.ID)
	channelType := canonicalNotificationChannelID(ch.ChannelType)
	if channelType == "" {
		channelType = id
	}
	return notificationChannelResponse{ // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)
		ID:                 id,
		ChannelType:        channelType,
		Label:              firstNonEmpty(strings.TrimSpace(ch.Label), notificationChannelDefaultLabel(id), id),
		Category:           notificationChannelCategory(channelType),
		Configured:         ch.Enabled && strings.TrimSpace(ch.EndpointURL) != "",
		Enabled:            ch.Enabled,
		Delivery:           tenantchannel.Describe(channelType),
		Description:        notificationChannelDescription(channelType),
		Source:             "tenant",
		EndpointConfigured: strings.TrimSpace(ch.EndpointURL) != "",
		CredentialRef:      redactCredentialRef(ch.CredentialRef),
		SecretHandling:     "credential reference redacted; tenant channel endpoint metadata is read only by the delivery worker",
		UpdatedAt:          &ch.UpdatedAt,
	}
}

func normalizeNotificationSeverity(raw string) (string, error) {
	severity := strings.ToLower(strings.TrimSpace(raw))
	switch severity {
	case "":
		return notify.AlertSeverityInformational, nil
	case "info":
		return notify.AlertSeverityInformational, nil
	case notify.AlertSeverityLow, notify.AlertSeverityInformational, notify.AlertSeverityWarning, notify.AlertSeverityCritical:
		return severity, nil
	default:
		return "", errStatus(http.StatusBadRequest, "severity must be low, informational, warning, or critical")
	}
}

func normalizeRoutingChannels(channels []string, supported map[string]bool) ([]string, error) {
	seen := make(map[string]bool, len(channels))
	out := make([]string, 0, len(channels))
	for _, raw := range channels {
		id := canonicalNotificationChannelID(raw)
		if id == "" {
			continue
		}
		if !supported[id] {
			return nil, errStatus(http.StatusBadRequest, "unsupported notification channel "+id)
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out, nil
}

func notificationRoutingPolicyPathID(r *http.Request) (string, error) {
	id := strings.TrimSpace(r.PathValue("id"))
	if _, err := guuid.Parse(id); err != nil {
		return "", errStatus(http.StatusBadRequest, "notification routing policy id must be a UUID")
	}
	return id, nil
}

func toNotificationRoutingPolicyResponse(p store.NotificationRoutingPolicy) notificationRoutingPolicyResponse {
	interval := p.DigestInterval
	if interval <= 0 {
		interval = 86400
	}
	timezone := p.DigestTimezone
	if timezone == "" {
		timezone = "UTC"
	}
	return notificationRoutingPolicyResponse{
		ID:                 p.ID,
		TenantID:           p.TenantID,
		Name:               p.Name,
		ScopeKind:          firstNonEmpty(p.ScopeKind, "manual"),
		ScopeRef:           p.ScopeRef,
		ChannelsBySeverity: copyChannelMatrix(p.ChannelsBySeverity),
		DefaultChannels:    append([]string{}, p.DefaultChannels...),
		OwnerRef:           p.OwnerRef,
		OwnerEmail:         p.OwnerEmail,
		DigestInterval:     interval,
		DigestTimezone:     timezone,
		DigestPreview: notificationDigestPreviewResponse{
			IntervalSeconds: interval,
			Timezone:        timezone,
			NextRunAt:       nextDigestPreview(p.UpdatedAt, interval),
		},
		CreatedAt: p.CreatedAt,
		UpdatedAt: p.UpdatedAt,
	}
}

func supportedNotificationWorkspace(workspace string) bool {
	switch workspace {
	case "certificate-lifecycle", "machine-workload-trust", "secrets-access", "software-trust", "trust-operations":
		return true
	default:
		return false
	}
}

func copyChannelMatrix(in map[string][]string) map[string][]string {
	out := make(map[string][]string, len(in))
	for k, v := range in {
		out[k] = append([]string{}, v...)
	}
	return out
}

func nextDigestPreview(anchor time.Time, intervalSeconds int) time.Time {
	if intervalSeconds <= 0 {
		intervalSeconds = 86400
	}
	interval := time.Duration(intervalSeconds) * time.Second
	if anchor.IsZero() {
		return time.Now().UTC().Add(interval)
	}
	next := anchor.UTC().Add(interval)
	now := time.Now().UTC()
	if next.After(now) {
		return next
	}
	behind := now.Sub(next)
	steps := int64(behind/interval) + 1
	return next.Add(time.Duration(steps) * interval)
}

func redactCredentialRef(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	return "redacted"
}

func notificationPageParams(r *http.Request, tenantID string) (limit int, after int64, status string, err error) {
	if order := r.URL.Query().Get("order"); order != "" && order != "asc" && order != "desc" {
		return 0, 0, "", errStatus(http.StatusBadRequest, "order must be asc or desc")
	}
	limit, err = pageLimit(r)
	if err != nil {
		return 0, 0, "", errStatusFrom(http.StatusBadRequest, err)
	}
	if c := r.URL.Query().Get("cursor"); c != "" {
		after, err = decodeNotificationCursor(tenantID, c)
		if err != nil {
			return 0, 0, "", errStatus(http.StatusBadRequest, "invalid cursor")
		}
	}
	status, err = parseNotificationStatus(r.URL.Query().Get("status"))
	if err != nil {
		return 0, 0, "", err
	}
	return limit, after, status, nil
}

func parseNotificationStatus(raw string) (string, error) {
	status := strings.ToLower(strings.TrimSpace(raw))
	switch status {
	case "", "pending", "sent", "dead", "read", store.NotificationCanceled:
		return status, nil
	default:
		return "", errStatus(http.StatusBadRequest, "status must be pending, sent, dead, read, or canceled")
	}
}

// notificationPathID reads the notification ID a tenant was shown and returns
// the row it stands for. The ID in the API is the tenant's masked form of the
// outbox row ID, which is a counter every tenant shares (M0067).
func notificationPathID(r *http.Request, tenantID string) (int64, error) {
	shown, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || shown <= 0 {
		return 0, errStatus(http.StatusBadRequest, "notification id must be a positive integer")
	}
	id, ok := tenantview.UnmaskID(tenantID, tenantview.OutboxID, shown)
	if !ok || id <= 0 {
		return 0, errStatus(http.StatusNotFound, "notification not found")
	}
	return id, nil
}

func encodeNotificationCursor(tenantID string, id int64) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(tenantview.MaskID(tenantID, tenantview.OutboxID, id), 10)))
}

func decodeNotificationCursor(tenantID, cursor string) (int64, error) {
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return 0, err
	}
	shown, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil || shown < 0 {
		return 0, errors.New("invalid notification cursor")
	}
	id, ok := tenantview.UnmaskID(tenantID, tenantview.OutboxID, shown)
	if !ok {
		return 0, errors.New("invalid notification cursor")
	}
	return id, nil
}

// deletedOwnerName stands for the name of an owner record that no longer exists.
const deletedOwnerName = "A deleted owner record"

// nameNoticeOwners fills in the owner's name where a stored message holds only the record's ID,
// as a personal request does. Somebody who may read owners sees the name that the record has
// now; an address is only in that record.
func (a *API) nameNoticeOwners(ctx context.Context, tenantID string, items []notificationResponse) error {
	nameless := func(item notificationResponse) bool { return item.OwnerID != "" && item.OwnerName == "" }
	if !slices.ContainsFunc(items, nameless) || !applicationSectionAllowed(ctx, tenantID, authz.OwnersRead) {
		return nil
	}
	ids := make([]string, 0, len(items))
	for _, item := range items {
		if nameless(item) {
			ids = append(ids, item.OwnerID)
		}
	}
	names, err := a.store.OwnerNames(ctx, tenantID, ids)
	if err != nil {
		return err
	}
	for i := range items {
		if !nameless(items[i]) {
			continue
		}
		if name, ok := names[items[i].OwnerID]; ok {
			items[i].OwnerName = name
		} else {
			items[i].OwnerName = deletedOwnerName
		}
	}
	return nil
}

// sayNoticeCertificate names the certificate of a notice as its delivery does, so the
// console and the command line say what the mail said, as far as the caller may read
// certificates, destinations and owners. An approval request keeps the view that its
// reviewer is allowed.
func (a *API) sayNoticeCertificate(ctx context.Context, n notificationResponse) notificationResponse {
	if n.Kind == notify.KindApprovalRequest {
		return n
	}
	sight := notify.Sight{
		Certificates: applicationSectionAllowed(ctx, n.TenantID, authz.CertsRead),
		Places:       applicationSectionAllowed(ctx, n.TenantID, authz.ConnectorsRead),
		Owners:       applicationSectionAllowed(ctx, n.TenantID, authz.OwnersRead),
	}
	if !sight.Owners {
		n.OwnerName = ""
	}
	n.Detail = notify.WithCertificate(ctx, a.store, notify.Alert{Kind: n.Kind, TenantID: n.TenantID, Detail: n.Detail,
		CertificateID: n.CertificateID, CertificateFingerprint: n.CertificateFingerprint, IdentityID: n.IdentityID, OwnerName: n.OwnerName}, sight).Detail
	return n
}

func toNotificationResponse(row store.NotificationOutboxRecord) notificationResponse {
	var alert notify.Alert
	_ = json.Unmarshal(row.Payload, &alert)
	// The private routing binding can name an interim responder.
	// Only an actual owner belongs in the public certificate owner fields.
	if alert.Response != nil && alert.Response.Ownership != nil && alert.Response.Ownership.Interim {
		alert.OwnerID = ""
	}
	// A notice that was delivered went to the people it names, and that stays on
	// record. Only a notice that can still be sent leaves them out.
	if row.Status != "delivered" {
		alert = alert.WithoutUnassignedContacts()
	}
	if alert.Kind == notify.KindApprovalRequest {
		// The original alert contains the requester and target, which may
		// belong to a restricted secret environment. Resolve them on reads.
		alert.Subject = ""
		alert.Detail = ""
	}
	var notAfter *time.Time
	if !alert.NotAfter.IsZero() {
		t := alert.NotAfter
		notAfter = &t
	}
	// A notice that has no channel to go to has not failed: the dispatcher looks
	// at it again and finds nothing to send it with. Say that, and do not count
	// those looks as attempts. After closure keep the queue state until the
	// worker cancels the warning, but no longer ask for a channel.
	waiting := row.Status == "pending" && row.LastError == "notification_receiver_not_configured"
	attempts := row.Attempts
	if waiting {
		attempts = 0
	}
	return notificationResponse{
		Response:               responseForExpiry(row, alert),
		ID:                     strconv.FormatInt(tenantview.MaskID(row.TenantID, tenantview.OutboxID, row.ID), 10),
		TenantID:               row.TenantID,
		Destination:            row.Destination,
		Kind:                   alert.Kind,
		IdentityID:             alert.IdentityID,
		OperationID:            alert.OperationID,
		CertificateFingerprint: alert.CertificateFingerprint,
		DeploymentReceiptID:    alert.DeploymentReceiptID,
		DeploymentRecordedAt:   alert.DeploymentRecordedAt,
		RotationRunID:          alert.RotationRunID,
		RenewalJobID:           shownRenewalAlertJobID(row.TenantID, alert),
		RenewalAttempt:         alert.RenewalAttempt,
		CertificateID:          alert.CertificateID,
		Subject:                alert.Subject,
		Serial:                 alert.Serial,
		NotAfter:               notAfter,
		Detail:                 shownRenewalAlertDetail(row.TenantID, alert),
		Severity:               alert.Severity,
		RoutingPolicyID:        alert.RoutingPolicyID,
		ThresholdDays:          alert.ThresholdDays,
		OwnerID:                alert.OwnerID,
		OwnerName:              alert.OwnerName,
		OwnerEmail:             alert.OwnerEmail,
		EscalationRecipients:   append([]notify.AlertRecipient(nil), alert.EscalationRecipients...),
		Status:                 row.Status,
		Attempts:               attempts,
		WaitingForChannel:      waiting && !row.SiteClosed,
		LastError:              row.LastError,
		FailureChannel:         row.FailureChannel,
		FailureTarget:          row.FailureTarget,
		FailureDetail:          row.FailureDetail,
		HasRetryHistory:        row.HasRetryHistory,
		IdempotencyKey:         row.IdempotencyKey,
		CreatedAt:              row.CreatedAt,
		DeliveredAt:            row.DeliveredAt,
		ReadAt:                 row.ReadAt,
		CertificateRenewed:     row.CertificateRenewed,
		Recovered:              row.IncidentEnded,
		SiteClosed:             row.SiteClosed,
	}
}

func notificationChannelCatalog(configured []string) []notificationChannelResponse {
	configuredSet := make(map[string]bool, len(configured))
	for _, name := range configured {
		id := canonicalNotificationChannelID(name)
		if id != "" {
			configuredSet[id] = true
		}
	}
	base := []notificationChannelResponse{
		{ID: "email", Label: "Email", Category: "smtp", Description: "SMTP email alert delivery"},
		{ID: "slack", Label: "Slack", Category: "chat", Description: "Slack incoming-webhook alert delivery"},
		{ID: "msteams", Label: "Microsoft Teams", Category: "chat", Description: "Microsoft Teams incoming-webhook alert delivery"},
		{ID: "sms", Label: "SMS", Category: "mobile", Description: "SMS gateway alert delivery"},
		{ID: "siem", Label: "SIEM", Category: "security", Description: "Security-event collector alert delivery"},
		{ID: "pagerduty", Label: "PagerDuty", Category: "incident", Description: "PagerDuty Events API alert delivery"},
		{ID: "opsgenie", Label: "OpsGenie", Category: "incident", Description: "OpsGenie alert delivery"},
		{ID: "webhook", Label: "Webhook", Category: "webhook", Description: "Generic HMAC-signed webhook alert delivery"},
		{ID: "servicenow", Label: "ServiceNow tickets", Category: "ticket", Description: "One ServiceNow ticket per case, closed when the case ends"},
		{ID: "jira", Label: "Jira issues", Category: "ticket", Description: "One Jira issue per case, closed when the case ends"},
	}
	seen := make(map[string]bool, len(base))
	for i := range base {
		base[i].Configured = configuredSet[base[i].ID]
		base[i].Enabled = base[i].Configured
		base[i].ChannelType = base[i].ID
		base[i].Source = "process"
		base[i].Delivery = "notification.* outbox fanout"
		seen[base[i].ID] = true
	}
	for _, name := range configured {
		id := canonicalNotificationChannelID(name)
		if id == "" || seen[id] {
			continue
		}
		base = append(base, notificationChannelResponse{
			ID: id, Label: id, Category: "custom", Configured: true,
			Enabled: true, ChannelType: id, Source: "process",
			Delivery: "notification.* outbox fanout", Description: "Custom registered notification sink",
		})
		seen[id] = true
	}
	return base
}

func notificationChannelFamilySupported(id string) bool {
	id = canonicalNotificationChannelID(id)
	for _, channel := range notificationChannelCatalog(nil) {
		if channel.ID == id {
			return true
		}
	}
	return false
}

func notificationChannelDefaultLabel(id string) string {
	id = canonicalNotificationChannelID(id)
	for _, channel := range notificationChannelCatalog(nil) {
		if channel.ID == id {
			return channel.Label
		}
	}
	return ""
}

func notificationChannelCategory(id string) string {
	id = canonicalNotificationChannelID(id)
	for _, channel := range notificationChannelCatalog(nil) {
		if channel.ID == id {
			return channel.Category
		}
	}
	return "custom"
}

func notificationChannelDescription(id string) string {
	id = canonicalNotificationChannelID(id)
	for _, channel := range notificationChannelCatalog(nil) {
		if channel.ID == id {
			return channel.Description
		}
	}
	return "Tenant-authored notification sink"
}

func canonicalNotificationChannelID(name string) string {
	id := strings.ToLower(strings.TrimSpace(name))
	compact := strings.NewReplacer(" ", "", "-", "", "_", "").Replace(id)
	switch compact {
	case "teams", "microsoftteams", "msftteams", "msteams":
		return "msteams"
	default:
		return id
	}
}

// WithNotificationEndpointValidator wires the deployment-owned per-tenant
// egress policy. No field on a tenant-authored channel can change that policy.
func WithNotificationEndpointValidator(validate func(tenantID, endpoint string) error) Option {
	return func(c *config) { c.notificationEgress = validate }
}
