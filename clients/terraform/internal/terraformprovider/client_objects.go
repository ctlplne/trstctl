// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"context"
	"net/http"
	"net/url"
	"strings"
)

// Owner is a person, team or service that certificates and secrets name.
type Owner struct {
	ID              string   `json:"id,omitempty"`
	Kind            string   `json:"kind"`
	Name            string   `json:"name"`
	Email           string   `json:"email,omitempty"`
	ApplicationID   string   `json:"application_id,omitempty"`
	Service         string   `json:"service,omitempty"`
	BusinessUnit    string   `json:"business_unit,omitempty"`
	Environment     string   `json:"environment,omitempty"`
	EscalationChain []string `json:"escalation_chain,omitempty"`
}

func ownerPath(template, id string) string {
	return strings.Replace(template, "{id}", url.PathEscape(id), 1)
}

func (c *Client) CreateOwner(ctx context.Context, in Owner, idempotencyKey string) (Owner, error) {
	var out Owner
	err := c.do(ctx, routeCreateOwnerMethod, routeCreateOwnerPath, in, idempotencyKey, &out)
	return out, err
}

func (c *Client) GetOwner(ctx context.Context, id string) (Owner, error) {
	var out Owner
	err := c.do(ctx, routeGetOwnerMethod, ownerPath(routeGetOwnerPath, id), nil, "", &out)
	return out, err
}

func (c *Client) UpdateOwner(ctx context.Context, id string, in Owner, idempotencyKey string) (Owner, error) {
	in.ID = ""
	var out Owner
	err := c.do(ctx, routeUpdateOwnerMethod, ownerPath(routeUpdateOwnerPath, id), in, idempotencyKey, &out)
	return out, err
}

func (c *Client) DeleteOwner(ctx context.Context, id, idempotencyKey string) error {
	return c.do(ctx, routeDeleteOwnerMethod, ownerPath(routeDeleteOwnerPath, id), nil, idempotencyKey, nil)
}

// FindOwners returns every owner with exactly this name, of this kind when
// kind is not empty.
func (c *Client) FindOwners(ctx context.Context, name, kind string) ([]Owner, error) {
	var found []Owner
	cursor := ""
	for {
		path := routeListOwnersPath + "?limit=100"
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		var page struct {
			Items      []Owner `json:"items"`
			NextCursor string  `json:"next_cursor"`
		}
		if err := c.do(ctx, routeListOwnersMethod, path, nil, "", &page); err != nil {
			return nil, err
		}
		for _, o := range page.Items {
			if o.Name == name && (kind == "" || o.Kind == kind) {
				found = append(found, o)
			}
		}
		if page.NextCursor == "" {
			return found, nil
		}
		cursor = page.NextCursor
	}
}

// NotificationChannel is a tenant notification destination. The server
// redacts the endpoint it returns, so Endpoint is never read back.
type NotificationChannel struct {
	ID            string `json:"id"`
	ChannelType   string `json:"channel_type"`
	Label         string `json:"label"`
	EndpointURL   string `json:"endpoint_url,omitempty"`
	CredentialRef string `json:"credential_ref,omitempty"`
	Enabled       bool   `json:"enabled"`
	Source        string `json:"source,omitempty"`
	// EndpointConfigured is true when the server holds an endpoint it will not
	// show.
	EndpointConfigured bool `json:"endpoint_configured,omitempty"`
}

func channelPath(template, id string) string {
	return strings.Replace(template, "{id}", url.PathEscape(id), 1)
}

func (c *Client) CreateNotificationChannel(ctx context.Context, in NotificationChannel, idempotencyKey string) (NotificationChannel, error) {
	var out NotificationChannel
	err := c.do(ctx, routeCreateNotificationChannelMethod, routeCreateNotificationChannelPath, in, idempotencyKey, &out)
	return out, err
}

func (c *Client) GetNotificationChannel(ctx context.Context, id string) (NotificationChannel, error) {
	var out NotificationChannel
	err := c.do(ctx, routeGetNotificationChannelMethod, channelPath(routeGetNotificationChannelPath, id), nil, "", &out)
	return out, err
}

func (c *Client) UpdateNotificationChannel(ctx context.Context, in NotificationChannel, idempotencyKey string) (NotificationChannel, error) {
	var out NotificationChannel
	err := c.do(ctx, routeUpdateNotificationChannelMethod, channelPath(routeUpdateNotificationChannelPath, in.ID), in, idempotencyKey, &out)
	return out, err
}

func (c *Client) DeleteNotificationChannel(ctx context.Context, id, idempotencyKey string) error {
	return c.do(ctx, routeDeleteNotificationChannelMethod, channelPath(routeDeleteNotificationChannelPath, id), nil, idempotencyKey, nil)
}

// AccessRole is a tenant custom role: a named set of permissions.
type AccessRole struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Permissions []string `json:"permissions"`
	Custom      bool     `json:"custom,omitempty"`
}

func (c *Client) DefineAccessRole(ctx context.Context, in AccessRole, idempotencyKey string) (AccessRole, error) {
	var out AccessRole
	body := map[string]any{"permissions": in.Permissions}
	if in.Description != "" {
		body["description"] = in.Description
	}
	err := c.do(ctx, routeDefineTenantCustomRoleMethod, strings.Replace(routeDefineTenantCustomRolePath, "{name}", url.PathEscape(in.Name), 1), body, idempotencyKey, &out)
	return out, err
}

func (c *Client) DeleteAccessRole(ctx context.Context, name, idempotencyKey string) error {
	return c.do(ctx, routeDeleteTenantCustomRoleMethod, strings.Replace(routeDeleteTenantCustomRolePath, "{name}", url.PathEscape(name), 1), nil, idempotencyKey, nil)
}

// GetCustomRole finds one tenant custom role by name; the API lists roles but
// has no read of a single one.
func (c *Client) GetCustomRole(ctx context.Context, name string) (AccessRole, error) {
	cursor := ""
	for {
		path := routeListAccessRolesPath
		if cursor != "" {
			path += "?cursor=" + url.QueryEscape(cursor)
		}
		var page struct {
			Items      []AccessRole `json:"items"`
			NextCursor string       `json:"next_cursor"`
		}
		if err := c.do(ctx, routeListAccessRolesMethod, path, nil, "", &page); err != nil {
			return AccessRole{}, err
		}
		for _, r := range page.Items {
			if r.Name == name && r.Custom {
				return r, nil
			}
		}
		if page.NextCursor == "" {
			return AccessRole{}, &Error{StatusCode: http.StatusNotFound, Detail: "no custom role named " + name}
		}
		cursor = page.NextCursor
	}
}
