// SPDX-License-Identifier: BUSL-1.1

package native

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/azurekv"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/pluginhost"
	"trstctl.com/trstctl/internal/secretjson"
	"trstctl.com/trstctl/internal/secrettext"
)

// The guest names a host credential. Neither the refresh material nor the
// resulting access token crosses the module boundary. Only the host can
// exchange the grant and apply it to the approved resource.
const (
	cloudHandle   = "trstctl-host-cloud-access"
	microsoftHost = "login.microsoftonline.com"
	googleHost    = "oauth2.googleapis.com"
	googleAPI     = "https://certificatemanager.googleapis.com"
)

var (
	azureOrigin  = regexp.MustCompile(`^https://[a-z][a-z0-9-]{1,22}[a-z0-9]\.vault\.azure\.net$`)
	cloudSegment = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$`)
	azureGUID    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

func validateCloudAuthorization(family string, t Target) error {
	if t.OAuthCredentialsRef == "" {
		return nil
	}
	if t.BearerTokenRef != "" {
		return errors.New("connector: choose either oauth_credentials_ref or bearer_token_ref")
	}
	// The connector sees a name, never a file or an inline credential.
	// The tenant store checks the canonical spelling, version and current
	// read permission before releasing any value to this host or its relay.
	ref, stored := strings.CutPrefix(t.OAuthCredentialsRef, "secret://")
	if !stored || ref == "" || strings.HasPrefix(ref, "?") || strings.ContainsAny(ref, " \t\r\n#") {
		return errors.New("connector: oauth_credentials_ref must name a stored secret")
	}
	switch family {
	case "azure-keyvault":
		if !azureOrigin.MatchString(t.Endpoint) || strings.Contains(t.Endpoint, "--") {
			return errors.New("connector: renewable Azure access requires the exact public https://<vault>.vault.azure.net origin")
		}
	case "gcp-certificate-manager":
		if t.Endpoint != googleAPI || !cloudSegment.MatchString(t.Project) || !cloudSegment.MatchString(t.Location) {
			return errors.New("connector: renewable Google access requires https://certificatemanager.googleapis.com and one project and location")
		}
	default:
		return errors.New("connector: renewable access is supported only by Azure Key Vault and Google Certificate Manager")
	}
	return nil
}

type cloudFamily = connector.LifecycleOperations

// RenewableCloud holds one attempt's authorization. It wraps either the
// in-process connector or its isolated counterpart. All requests, including
// exchanges, still pass through the original egress policy and sandbox.
type RenewableCloud struct {
	cloudFamily
	inner                  cloudFamily
	target                 Target
	issuer, origin, prefix string
	mu                     sync.Mutex
	form, access           *secret.Buffer
	renewAt                time.Time
	now                    func() time.Time
}

func buildRenewable(family string, target Target, require Require) (connector.Connector, []interface{ Destroy() }, error) {
	raw, err := credential(require, target.OAuthCredentialsRef, "cloud OAuth credential")
	if err != nil {
		return nil, nil, err
	}
	c := &RenewableCloud{origin: target.Endpoint, now: time.Now}
	if err := c.configure(family, target, raw); err != nil {
		return nil, nil, err
	}
	target.OAuthCredentialsRef = ""
	target.BearerTokenRef = cloudHandle
	c.target = target
	built, owners, err := buildCloud(family, target, func(ref, _ string) ([]byte, error) {
		if ref != cloudHandle {
			return nil, errors.New("connector: unexpected cloud credential request")
		}
		return []byte(cloudHandle), nil
	})
	if err != nil {
		c.Close()
		return nil, nil, err
	}
	var ok bool
	c.inner, ok = built.(cloudFamily)
	if !ok {
		destroyAll(owners)
		c.Close()
		return nil, nil, errors.New("connector: incomplete cloud operations")
	}
	c.cloudFamily = connector.WithOperationScope(c.inner, c)
	return c, owners, nil
}

// BindGuest only exports the public target and its local handle. In particular
// it never forwards the host's credential map to the module.
func (c *RenewableCloud) BindGuest(bind func(connector.Connector, string, Target, map[string][]byte) (connector.Connector, error)) (connector.Connector, error) {
	bound, err := bind(c.inner, c.Name(), c.target, map[string][]byte{cloudHandle: []byte(cloudHandle)})
	if err != nil {
		return nil, err
	}
	guest, ok := bound.(cloudFamily)
	if !ok {
		return nil, errors.New("connector: guest missing cloud operations")
	}
	c.inner = guest
	c.cloudFamily = connector.WithOperationScope(guest, c)
	return c, nil
}

func (c *RenewableCloud) Name() string { return c.inner.Name() }
func (c *RenewableCloud) Capabilities() pluginhost.Grant {
	host := googleHost
	if c.Name() == "azure-keyvault" {
		host = microsoftHost
	}
	return c.inner.Capabilities().WithPathPrefix(pluginhost.CapNetDial, host)
}
func (c *RenewableCloud) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.form != nil {
		c.form.Destroy()
		c.form = nil
	}
	c.discard()
}
func (c *RenewableCloud) discard() {
	if c.access != nil {
		c.access.Destroy()
		c.access = nil
	}
	c.renewAt = time.Time{}
}

func (c *RenewableCloud) Inspect(sb connector.Sandbox) connector.Sandbox {
	return cloudSandbox{Sandbox: sb, auth: c}
}
func (c *RenewableCloud) Install(sb connector.Sandbox) connector.Sandbox {
	return cloudSandbox{Sandbox: sb, auth: c, mutate: true}
}
func (c *RenewableCloud) Restore(sb connector.Sandbox) connector.Sandbox {
	return cloudSandbox{Sandbox: sb, auth: c, mutate: true, restore: true}
}

type cloudSandbox struct {
	connector.Sandbox
	auth            *RenewableCloud
	mutate, restore bool
}

// Allow only the resource types and verbs needed by this operation. In
// particular, listing a vault cannot be used to fetch a secret or import a key.
func (s cloudSandbox) allowed(method, resource string) bool {
	parts := strings.Split(resource, "/")
	n := len(parts)
	read := method == http.MethodGet
	if s.auth.origin != googleAPI {
		switch parts[0] {
		case "certificates":
			return read && n <= 3 || s.mutate && method == http.MethodPost && n == 3 && parts[2] == "import"
		case "secrets":
			return s.restore && read && n == 3
		case "keys":
			// Get Key of one version, to read whether it is in the HSM.
			return read && n == 3
		}
		return false
	}
	switch parts[0] {
	case "certificates":
		return read && n <= 2 || s.mutate && (method == http.MethodPatch && n == 2 || method == http.MethodPost && n == 1)
	case "certificateMaps":
		return n == 4 && parts[2] == "certificateMapEntries" && (read || s.mutate && method == http.MethodPatch)
	case "operations":
		return read && n == 2
	}
	return false
}

func (s cloudSandbox) Request(req *http.Request) (*http.Response, error) {
	c := s.auth
	if req == nil {
		return nil, errors.New("connector: missing cloud request")
	}
	delegated := false
	defer func() {
		if !delegated && req.Body != nil {
			_ = req.Body.Close()
		}
	}()
	u := req.URL
	if u == nil || u.Scheme != "https" || "https://"+u.Host != c.origin || u.User != nil || u.Opaque != "" || u.Fragment != "" ||
		req.Host != "" && req.Host != u.Host || !strings.HasPrefix(u.Path, c.prefix) || path.Clean(u.Path) != u.Path || u.RawPath != "" ||
		!s.allowed(req.Method, strings.TrimPrefix(u.Path, c.prefix)) ||
		strings.ContainsAny(u.Path, "\\%") || req.Header.Get("Authorization") != "Bearer "+cloudHandle {
		return nil, errors.New("connector: cloud request outside the approved target")
	}
	// Serialize acquisition with use. Only a read can be retried after an
	// explicit 401. Never replay an import, patch or bind after any error.
	c.mu.Lock()
	defer c.mu.Unlock()
	for attempt := 0; ; attempt++ {
		if err := req.Context().Err(); err != nil {
			return nil, err
		}
		if c.form == nil {
			return nil, errors.New("connector: cloud authorization is closed")
		}
		if c.access == nil || !c.now().Before(c.renewAt) {
			c.discard()
			if err := c.exchange(req.Context(), s.Sandbox); err != nil {
				return nil, err
			}
		}
		outgoing := req.Clone(req.Context())
		outgoing.Header.Set("Authorization", secrettext.Prefixed("Bearer ", c.access.Bytes()))
		delegated = true
		resp, err := connector.RequestNoRedirect(s.Sandbox, outgoing)
		if err != nil {
			return nil, errors.New("connector: cloud request failed in transport")
		}
		resp.Request = req
		if resp.StatusCode != http.StatusUnauthorized {
			return resp, nil
		}
		c.discard()
		if attempt != 0 || req.Method != http.MethodGet || req.Body != nil && req.Body != http.NoBody {
			return resp, nil
		}
		_ = secret.DrainBounded(resp.Body, 4<<10)
		_ = resp.Body.Close()
	}
}

// Check the field names without making a decoder copy of the secret values.
type ignoredGrantValue struct{}

func (*ignoredGrantValue) UnmarshalJSON([]byte) error { return nil }

func (c *RenewableCloud) configure(family string, target Target, raw []byte) error {
	invalid := errors.New("connector: check the stored OAuth credential and its exact target, client and grant")
	if len(raw) == 0 || len(raw) > 64<<10 {
		return invalid
	}
	var grant struct {
		TenantID     string                 `json:"tenant_id"`
		Vault        string                 `json:"vault"`
		Project      string                 `json:"project"`
		Location     string                 `json:"location"`
		ClientID     string                 `json:"client_id"`
		ClientSecret secretjson.StringBytes `json:"client_secret"`
		RefreshToken secretjson.StringBytes `json:"refresh_token"`
	}
	var fields map[string]ignoredGrantValue
	if json.Unmarshal(raw, &fields) != nil {
		return invalid
	}
	for field := range fields {
		switch field {
		case "client_id", "client_secret":
		case "tenant_id", "vault":
			if family != "azure-keyvault" {
				return invalid
			}
		case "project", "location", "refresh_token":
			if family != "gcp-certificate-manager" {
				return invalid
			}
		default:
			return invalid
		}
	}
	err := json.Unmarshal(raw, &grant)
	defer secret.Wipe(grant.ClientSecret)
	defer secret.Wipe(grant.RefreshToken)
	if err != nil || strings.TrimSpace(grant.ClientID) == "" || len(grant.ClientSecret) == 0 {
		return invalid
	}
	// Form escaping needs at most three bytes per input byte. Preallocate so
	// extending the slice never leaves an old secret-bearing backing array.
	form := make([]byte, 0, 3*len(raw)+256)
	defer secret.Wipe(form[:cap(form)])
	switch family {
	case "azure-keyvault":
		if !azureGUID.MatchString(grant.TenantID) || !azureGUID.MatchString(grant.ClientID) || target.Endpoint != "https://"+grant.Vault+".vault.azure.net" ||
			grant.Project != "" || grant.Location != "" || len(grant.RefreshToken) > 0 {
			return invalid
		}
		c.issuer = "https://" + microsoftHost + "/" + grant.TenantID + "/oauth2/v2.0/token"
		c.prefix = "/"
		form = secrettext.AppendFormPair(form, "grant_type", []byte("client_credentials"))
		form = secrettext.AppendFormPair(form, "scope", []byte(azurekv.DefaultScope))
	case "gcp-certificate-manager":
		if !strings.HasSuffix(grant.ClientID, ".apps.googleusercontent.com") || grant.Project != target.Project || grant.Location != target.Location || grant.Vault != "" || grant.TenantID != "" || len(grant.RefreshToken) == 0 {
			return invalid
		}
		c.issuer = "https://" + googleHost + "/token"
		c.prefix = "/v1/projects/" + target.Project + "/locations/" + target.Location + "/"
		form = secrettext.AppendFormPair(form, "grant_type", []byte("refresh_token"))
		form = secrettext.AppendFormPair(form, "refresh_token", grant.RefreshToken)
	default:
		return invalid
	}
	form = secrettext.AppendFormPair(form, "client_id", []byte(grant.ClientID))
	form = secrettext.AppendFormPair(form, "client_secret", grant.ClientSecret)
	c.form, err = secret.NewFrom(form)
	return err
}

func (c *RenewableCloud) exchange(ctx context.Context, sb connector.Sandbox) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.issuer, bytes.NewReader(c.form.Bytes()))
	if err != nil {
		return errors.New("connector: invalid cloud token authority")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	started := c.now()
	resp, err := connector.RequestNoRedirect(sb, req)
	if err != nil {
		return errors.New("connector: cloud token exchange failed, check network access to the provider")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_ = secret.DrainBounded(resp.Body, 4<<10)
		return fmt.Errorf("connector: cloud token exchange returned HTTP %d, check the grant and authorize it again if expired", resp.StatusCode)
	}
	data, err := secret.ReadBounded(resp.Body, 64<<10)
	if err != nil {
		return errors.New("connector: could not read the cloud token response")
	}
	defer secret.Wipe(data)
	var reply struct {
		Access   secretjson.StringBytes `json:"access_token"`
		Type     string                 `json:"token_type"`
		Lifetime int64                  `json:"expires_in"`
		Error    json.RawMessage        `json:"error"`
	}
	err = json.Unmarshal(data, &reply)
	defer secret.Wipe(reply.Access)
	defer secret.Wipe(reply.Error)
	if err != nil || len(reply.Error) != 0 || len(reply.Access) == 0 || !strings.EqualFold(reply.Type, "Bearer") || reply.Lifetime <= 0 || reply.Lifetime > 86400 {
		return errors.New("connector: invalid cloud token response")
	}
	for _, b := range reply.Access {
		if b <= 32 || b >= 127 {
			return errors.New("connector: invalid cloud access token")
		}
	}
	ttl := time.Duration(reply.Lifetime) * time.Second
	c.renewAt = started.Add(ttl - min(time.Minute, ttl/5))
	if !c.now().Before(c.renewAt) {
		return errors.New("connector: cloud token arrived too close to expiry")
	}
	c.access, err = secret.NewFrom(reply.Access)
	return err
}
