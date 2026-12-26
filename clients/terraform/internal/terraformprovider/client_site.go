// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// pathWith puts one escaped value into the {id} or {name} placeholder of a route.
func pathWith(template, placeholder, value string) string {
	return strings.Replace(template, "{"+placeholder+"}", url.PathEscape(value), 1)
}

// listAll reads every page of a list route and calls keep for each item. It stops
// early when keep returns true.
func listAll[T any](ctx context.Context, c *Client, method, route string, keep func(T) bool) error {
	cursor := ""
	for {
		path := route + sep(route) + "limit=100"
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		var page struct {
			Items      []T    `json:"items"`
			NextCursor string `json:"next_cursor"`
		}
		if err := c.do(ctx, method, path, nil, "", &page); err != nil {
			return err
		}
		for _, item := range page.Items {
			if keep(item) {
				return nil
			}
		}
		if page.NextCursor == "" {
			return nil
		}
		cursor = page.NextCursor
	}
}

func notFound(what string) error {
	return &Error{StatusCode: http.StatusNotFound, Detail: what}
}

// DeploymentTarget is a destination: a connector with its settings.
type DeploymentTarget struct {
	ID         string          `json:"id,omitempty"`
	Name       string          `json:"name"`
	Connector  string          `json:"connector"`
	Config     json.RawMessage `json:"config,omitempty"`
	Enabled    bool            `json:"enabled"`
	RevisionID string          `json:"revision_id,omitempty"`
}

type deploymentTargetBody struct {
	Name      string          `json:"name"`
	Connector string          `json:"connector"`
	Config    json.RawMessage `json:"config,omitempty"`
	Enabled   *bool           `json:"enabled,omitempty"`
}

func (t DeploymentTarget) body() deploymentTargetBody {
	enabled := t.Enabled
	return deploymentTargetBody{Name: t.Name, Connector: t.Connector, Config: t.Config, Enabled: &enabled}
}

func (c *Client) CreateDeploymentTarget(ctx context.Context, in DeploymentTarget, key string) (DeploymentTarget, error) {
	var out DeploymentTarget
	err := c.do(ctx, routeCreateConnectorTargetMethod, routeCreateConnectorTargetPath, in.body(), key, &out)
	return out, err
}

func (c *Client) GetDeploymentTarget(ctx context.Context, id string) (DeploymentTarget, error) {
	var out DeploymentTarget
	err := c.do(ctx, routeGetConnectorTargetMethod, pathWith(routeGetConnectorTargetPath, "id", id), nil, "", &out)
	return out, err
}

func (c *Client) UpdateDeploymentTarget(ctx context.Context, id string, in DeploymentTarget, key string) (DeploymentTarget, error) {
	var out DeploymentTarget
	err := c.do(ctx, routeUpdateConnectorTargetMethod, pathWith(routeUpdateConnectorTargetPath, "id", id), in.body(), key, &out)
	return out, err
}

func (c *Client) DeleteDeploymentTarget(ctx context.Context, id, key string) error {
	return c.do(ctx, routeDeleteConnectorTargetMethod, pathWith(routeDeleteConnectorTargetPath, "id", id), nil, key, nil)
}

// FindDeploymentTargets returns every destination with exactly this name.
func (c *Client) FindDeploymentTargets(ctx context.Context, name string) ([]DeploymentTarget, error) {
	var page struct {
		Items []DeploymentTarget `json:"items"`
	}
	if err := c.do(ctx, routeListConnectorTargetsMethod, routeListConnectorTargetsPath, nil, "", &page); err != nil {
		return nil, err
	}
	var found []DeploymentTarget
	for _, t := range page.Items {
		if t.Name == name {
			found = append(found, t)
		}
	}
	return found, nil
}

// SitesUsing returns the sites that are still in service on a destination, by name.
func (c *Client) SitesUsing(ctx context.Context, targetID string) ([]string, error) {
	var impact struct {
		Identities []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"identities"`
	}
	if err := c.do(ctx, routeGetConnectorTargetChangeImpactMethod, pathWith(routeGetConnectorTargetChangeImpactPath, "id", targetID), nil, "", &impact); err != nil {
		return nil, err
	}
	var names []string
	for _, it := range impact.Identities {
		if it.Status != "retired" && it.Status != "revoked" {
			names = append(names, it.Name)
		}
	}
	return names, nil
}

// Agent is an enrolled agent, as far as a configuration needs it.
type Agent struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Status   string   `json:"status,omitempty"`
	Roles    []string `json:"roles,omitempty"`
	LastSeen string   `json:"last_seen_at,omitempty"`
}

// FindAgents returns every agent with exactly this name.
func (c *Client) FindAgents(ctx context.Context, name string) ([]Agent, error) {
	var out struct {
		Agents []Agent `json:"agents"`
	}
	if err := c.do(ctx, routeListAgentsMethod, routeListAgentsPath+"?name="+url.QueryEscape(name), nil, "", &out); err != nil {
		return nil, err
	}
	return out.Agents, nil
}

// Issuer is a certificate authority that an endpoint can name.
type Issuer struct {
	Source string `json:"source"`
	ID     string `json:"id"`
	Name   string `json:"name,omitempty"`
}

// FindIssuers returns every authority with exactly this name, of every source.
func (c *Client) FindIssuers(ctx context.Context, name string) ([]Issuer, error) {
	var out struct {
		Items []Issuer `json:"items"`
	}
	if err := c.do(ctx, routeListIssuanceRequestIssuersMethod, routeListIssuanceRequestIssuersPath, nil, "", &out); err != nil {
		return nil, err
	}
	var found []Issuer
	for _, it := range out.Items {
		if it.Name == name {
			found = append(found, it)
		}
	}
	return found, nil
}

// EndpointRequest is the review and the creation of one site: a name on a
// destination, with its owner, authority and profile.
type EndpointRequest struct {
	IdentityName        string `json:"identity_name"`
	OwnerID             string `json:"owner_id"`
	Issuer              Issuer `json:"issuer"`
	TargetID            string `json:"target_id"`
	ProfileName         string `json:"profile_name,omitempty"`
	SubjectKeyAlgorithm string `json:"subject_key_algorithm,omitempty"`
	Reason              string `json:"reason,omitempty"`
	ReplaceIdentityID   string `json:"replace_identity_id,omitempty"`
	PreviewFingerprint  string `json:"preview_fingerprint,omitempty"`
	// WildcardAcknowledged accepts that a wildcard certificate works for every
	// host directly under its domain.
	WildcardAcknowledged bool `json:"wildcard_blast_radius_acknowledged,omitempty"`
}

// EndpointPreview is what the server says about one site before it changes anything.
type EndpointPreview struct {
	Ready              bool     `json:"ready"`
	ApprovalRequired   bool     `json:"approval_required"`
	RequestFingerprint string   `json:"request_fingerprint"`
	Changes            []string `json:"changes"`
}

// EndpointBinding is the answer to creating a site.
type EndpointBinding struct {
	Identity struct {
		ID string `json:"id"`
	} `json:"identity"`
}

func (c *Client) PreviewEndpoint(ctx context.Context, in EndpointRequest) (EndpointPreview, error) {
	in.PreviewFingerprint = ""
	var out EndpointPreview
	err := c.do(ctx, routePreviewEndpointBindingMethod, routePreviewEndpointBindingPath, in, "", &out)
	return out, err
}

func (c *Client) CreateEndpoint(ctx context.Context, in EndpointRequest, key string) (EndpointBinding, error) {
	var out EndpointBinding
	err := c.do(ctx, routeCreateEndpointBindingMethod, routeCreateEndpointBindingPath, in, key, &out)
	return out, err
}

// EndpointView is what the control plane knows about one site now.
type EndpointView struct {
	Identity struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Status string `json:"status"`
		Kind   string `json:"kind"`
		// Attributes hold what the site was set up with; profile_name and
		// subject_key_algorithm are there only when someone chose them.
		Attributes map[string]any `json:"attributes"`
	} `json:"identity"`
	InventoryState string `json:"inventory_state"`
	Owner          struct {
		ID string `json:"id"`
	} `json:"owner"`
	Issuer struct {
		Source            string `json:"source"`
		ID                string `json:"id"`
		Name              string `json:"name"`
		CertificateIssuer string `json:"certificate_issuer"`
	} `json:"issuer"`
	Destination struct {
		TargetID string `json:"target_id"`
		Name     string `json:"name"`
	} `json:"destination"`
	Certificate struct {
		Serial    string     `json:"serial"`
		NotAfter  *time.Time `json:"not_after"`
		Placement string     `json:"placement"`
		Status    string     `json:"status"`
	} `json:"certificate"`
	Renewal struct {
		NextAction string `json:"next_action"`
	} `json:"renewal"`
	Served *struct {
		Fingerprint    string `json:"fingerprint"`
		MatchesCurrent bool   `json:"matches_current"`
	} `json:"served"`
}

func (c *Client) GetEndpoint(ctx context.Context, identityID string) (EndpointView, error) {
	var out EndpointView
	err := c.do(ctx, routeGetIdentityApplicationViewMethod, pathWith(routeGetIdentityApplicationViewPath, "id", identityID), nil, "", &out)
	return out, err
}

// EndpointRef is one certificate identity in a list.
type EndpointRef struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

// FindEndpoints returns the certificate identities that carry exactly this name
// and are still in service.
func (c *Client) FindEndpoints(ctx context.Context, name string) ([]EndpointRef, error) {
	var found []EndpointRef
	route := routeListIdentitiesPath + "?kind=x509_certificate&q=" + url.QueryEscape(name)
	err := listAll(ctx, c, routeListIdentitiesMethod, route, func(it EndpointRef) bool {
		if it.Name == name && it.Status != "retired" && it.Status != "revoked" {
			found = append(found, it)
		}
		return false
	})
	return found, err
}

// SiteClose is the answer of the close command for one site.
type SiteClose struct {
	IdentityID string   `json:"identity_id"`
	Name       string   `json:"name"`
	State      string   `json:"state"`
	Result     string   `json:"result"`
	Steps      []string `json:"steps"`
	Yours      []string `json:"yours"`
	Detail     string   `json:"detail"`
}

type siteCloseResult struct {
	ApprovalRequired bool        `json:"approval_required"`
	Items            []SiteClose `json:"items"`
}

// CloseSite takes one site out of service, or with preview only says how.
func (c *Client) CloseSite(ctx context.Context, identityID string, preview bool, key string) (siteCloseResult, error) {
	var out siteCloseResult
	body := map[string]any{"identity_ids": []string{identityID}, "preview": preview}
	err := c.do(ctx, routeCloseIdentitiesMethod, routeCloseIdentitiesPath, body, key, &out)
	return out, err
}

// sep joins a query to a route that may carry one already.
func sep(route string) string {
	if strings.Contains(route, "?") {
		return "&"
	}
	return "?"
}

// DiscoverySource is a place that trstctl looks for certificates.
type DiscoverySource struct {
	ID     string          `json:"id,omitempty"`
	Kind   string          `json:"kind"`
	Name   string          `json:"name"`
	Config json.RawMessage `json:"config,omitempty"`
}

// SaveDiscoverySource creates the source, or changes the one whose id it carries.
func (c *Client) SaveDiscoverySource(ctx context.Context, in DiscoverySource, key string) (DiscoverySource, error) {
	method, path := routeCreateDiscoverySourceMethod, routeCreateDiscoverySourcePath
	if in.ID != "" {
		method, path = routeUpdateDiscoverySourceMethod, pathWith(routeUpdateDiscoverySourcePath, "id", in.ID)
		in.ID = ""
	}
	var out DiscoverySource
	err := c.do(ctx, method, path, in, key, &out)
	return out, err
}

// GetDiscoverySource finds a source by its id; the API lists sources and has no read of one.
func (c *Client) GetDiscoverySource(ctx context.Context, id string) (DiscoverySource, error) {
	var found DiscoverySource
	ok := false
	err := listAll(ctx, c, routeListDiscoverySourcesMethod, routeListDiscoverySourcesPath, func(s DiscoverySource) bool {
		if s.ID == id {
			found, ok = s, true
		}
		return ok
	})
	if err == nil && !ok {
		err = notFound("no discovery source " + id)
	}
	return found, err
}

// FindDiscoverySources returns the sources with exactly this name.
func (c *Client) FindDiscoverySources(ctx context.Context, name string) ([]DiscoverySource, error) {
	var found []DiscoverySource
	err := listAll(ctx, c, routeListDiscoverySourcesMethod, routeListDiscoverySourcesPath, func(s DiscoverySource) bool {
		if s.Name == name {
			found = append(found, s)
		}
		return false
	})
	return found, err
}

// DiscoverySegment is a declared part of the network.
type DiscoverySegment struct {
	ID              string   `json:"id,omitempty"`
	Name            string   `json:"name"`
	Ranges          []string `json:"ranges"`
	StalenessHours  int64    `json:"staleness_hours"`
	Excluded        bool     `json:"excluded"`
	ExclusionReason string   `json:"exclusion_reason"`
}

// SaveDiscoverySegment declares a segment, or changes the one that has its name.
func (c *Client) SaveDiscoverySegment(ctx context.Context, in DiscoverySegment, key string) (DiscoverySegment, error) {
	in.ID = ""
	var out DiscoverySegment
	err := c.do(ctx, routeCreateDiscoverySegmentMethod, routeCreateDiscoverySegmentPath, in, key, &out)
	return out, err
}

// FindDiscoverySegment returns the first segment that match accepts; the API lists
// segments and has no read of one.
func (c *Client) FindDiscoverySegment(ctx context.Context, match func(DiscoverySegment) bool) (DiscoverySegment, bool, error) {
	var found DiscoverySegment
	ok := false
	err := listAll(ctx, c, routeListDiscoverySegmentsMethod, routeListDiscoverySegmentsPath, func(s DiscoverySegment) bool {
		if match(s) {
			found, ok = s, true
		}
		return ok
	})
	return found, ok, err
}

// DiscoverySchedule runs a source again and again.
type DiscoverySchedule struct {
	ID              string `json:"id,omitempty"`
	SourceID        string `json:"source_id"`
	Name            string `json:"name"`
	IntervalSeconds int64  `json:"interval_seconds"`
	Enabled         bool   `json:"enabled"`
	RetiredAt       string `json:"retired_at,omitempty"`
}

func (c *Client) CreateDiscoverySchedule(ctx context.Context, in DiscoverySchedule, key string) (DiscoverySchedule, error) {
	in.ID, in.RetiredAt = "", ""
	var out DiscoverySchedule
	err := c.do(ctx, routeCreateDiscoveryScheduleMethod, routeCreateDiscoverySchedulePath, in, key, &out)
	return out, err
}

func (c *Client) GetDiscoverySchedule(ctx context.Context, id string) (DiscoverySchedule, error) {
	var out DiscoverySchedule
	err := c.do(ctx, routeGetDiscoveryScheduleMethod, pathWith(routeGetDiscoverySchedulePath, "id", id), nil, "", &out)
	return out, err
}

// SetDiscoveryScheduleRunning pauses or resumes a schedule.
func (c *Client) SetDiscoveryScheduleRunning(ctx context.Context, id string, running bool, key string) error {
	method, route := routePauseDiscoveryScheduleMethod, routePauseDiscoverySchedulePath
	if running {
		method, route = routeResumeDiscoveryScheduleMethod, routeResumeDiscoverySchedulePath
	}
	return c.do(ctx, method, pathWith(route, "id", id), nil, key, nil)
}

func (c *Client) RetireDiscoverySchedule(ctx context.Context, id, key string) error {
	return c.do(ctx, routeRetireDiscoveryScheduleMethod, pathWith(routeRetireDiscoverySchedulePath, "id", id), nil, key, nil)
}

// RoutingPolicy sends the warnings of one scope to channels.
type RoutingPolicy struct {
	ID                 string              `json:"id,omitempty"`
	Name               string              `json:"name"`
	ScopeKind          string              `json:"scope_kind,omitempty"`
	ScopeRef           string              `json:"scope_ref,omitempty"`
	ChannelsBySeverity map[string][]string `json:"channels_by_severity,omitempty"`
	DefaultChannels    []string            `json:"default_channels,omitempty"`
	OwnerRef           string              `json:"owner_ref,omitempty"`
	OwnerEmail         string              `json:"owner_email,omitempty"`
	DigestInterval     int64               `json:"digest_interval_seconds,omitempty"`
	DigestTimezone     string              `json:"digest_timezone,omitempty"`
}

// RoutingPolicyPreview is the review of a policy that changes nothing.
type RoutingPolicyPreview struct {
	Ready           bool     `json:"ready"`
	Blockers        []string `json:"blockers"`
	MissingChannels []string `json:"missing_channels"`
}

func (c *Client) PreviewRoutingPolicy(ctx context.Context, in RoutingPolicy) (RoutingPolicyPreview, error) {
	in.ID = ""
	var out RoutingPolicyPreview
	err := c.do(ctx, routePreviewNotificationRoutingPolicyMethod, routePreviewNotificationRoutingPolicyPath, in, "", &out)
	return out, err
}

func (c *Client) CreateRoutingPolicy(ctx context.Context, in RoutingPolicy, key string) (RoutingPolicy, error) {
	in.ID = ""
	var out RoutingPolicy
	err := c.do(ctx, routeCreateNotificationRoutingPolicyMethod, routeCreateNotificationRoutingPolicyPath, in, key, &out)
	return out, err
}

func (c *Client) GetRoutingPolicy(ctx context.Context, id string) (RoutingPolicy, error) {
	var out RoutingPolicy
	err := c.do(ctx, routeGetNotificationRoutingPolicyMethod, pathWith(routeGetNotificationRoutingPolicyPath, "id", id), nil, "", &out)
	return out, err
}

func (c *Client) UpdateRoutingPolicy(ctx context.Context, id string, in RoutingPolicy, key string) (RoutingPolicy, error) {
	in.ID = ""
	var out RoutingPolicy
	err := c.do(ctx, routeUpdateNotificationRoutingPolicyMethod, pathWith(routeUpdateNotificationRoutingPolicyPath, "id", id), in, key, &out)
	return out, err
}

func (c *Client) DeleteRoutingPolicy(ctx context.Context, id, key string) error {
	return c.do(ctx, routeDeleteNotificationRoutingPolicyMethod, pathWith(routeDeleteNotificationRoutingPolicyPath, "id", id), nil, key, nil)
}

// FindRoutingPolicies returns the policies with exactly this name.
func (c *Client) FindRoutingPolicies(ctx context.Context, name string) ([]RoutingPolicy, error) {
	var out struct {
		Items []RoutingPolicy `json:"items"`
	}
	if err := c.do(ctx, routeListNotificationRoutingPoliciesMethod, routeListNotificationRoutingPoliciesPath, nil, "", &out); err != nil {
		return nil, err
	}
	var found []RoutingPolicy
	for _, p := range out.Items {
		if p.Name == name {
			found = append(found, p)
		}
	}
	return found, nil
}

// ActiveScheduleOf returns the schedule of a source that has not been retired, or
// nil when it has none. More than one is an error: the provider names one.
func (c *Client) ActiveScheduleOf(ctx context.Context, sourceID string) (*DiscoverySchedule, error) {
	var found []DiscoverySchedule
	err := listAll(ctx, c, routeListDiscoverySchedulesMethod, routeListDiscoverySchedulesPath, func(s DiscoverySchedule) bool {
		if s.SourceID == sourceID && s.RetiredAt == "" {
			found = append(found, s)
		}
		return false
	})
	if err != nil || len(found) == 0 {
		return nil, err
	}
	if len(found) > 1 {
		return nil, fmt.Errorf("the source has %d schedules; retire all but one", len(found))
	}
	return &found[0], nil
}
