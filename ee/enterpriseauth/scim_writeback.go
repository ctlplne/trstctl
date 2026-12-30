// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"trstctl.com/trstctl/ee/enterpriseauth/scim"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/trust"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// scimWritebackTarget is one tenant's directory: its SCIM endpoint, the
// attribute that names the login subject there, and the bearer in locked
// memory.
type scimWritebackTarget struct {
	TokenName        string
	Endpoint         string
	SubjectAttribute string
	bearer           *scimWritebackBearer
	// privateCIDRs are the private networks the operator lets this
	// directory's writeback reach; rootPEM is the internal CA its
	// certificate chains to, when it names one.
	privateCIDRs []netip.Prefix
	rootPEM      []byte
	// client is the SSRF-bounded outbound client for this endpoint: the
	// safe client for a real directory, the loopback client only for the
	// loopback endpoints configuration validation admits.
	client *http.Client
}

// scimWriteback delivers scim.writeback rows (A73): it reads the member's
// projected row, finds the directory's User by the same attribute the inbound
// token binds the login subject to, PATCHes active and the trstctl roles,
// reads the User back, and records the outcome as audit evidence. The
// directory's own words never enter the event log; a failure is a closed
// phrase and the outbox retries a transient one.
type scimWriteback struct {
	deps    api.SCIMWritebackDeps
	targets map[string]scimWritebackTarget
}

const (
	scimWritebackMaxResponse = 1 << 20
	scimWritebackTimeout     = 15 * time.Second
)

func newSCIMWriteback(deps api.SCIMWritebackDeps, targets map[string]scimWritebackTarget) *scimWriteback {
	for tenantID, target := range targets {
		if deps.HTTPClient != nil {
			target.client = deps.HTTPClient
		}
		targets[tenantID] = target
	}
	return &scimWriteback{deps: deps, targets: targets}
}

// withSCIMWritebackClient gives a target its outbound client: the loopback
// client only for the loopback endpoints configuration validation admits, the
// SSRF-bounded client for a real directory.
func withSCIMWritebackClient(target scimWritebackTarget) (scimWritebackTarget, error) {
	if scimWritebackLoopback(target.Endpoint) {
		target.client = netsec.InsecureLoopbackClient(scimWritebackTimeout)
		return target, nil
	}
	client, err := scimWritebackClient(target)
	if err != nil {
		return target, err
	}
	target.client = client
	return target, nil
}

// scimWritebackClient is the SSRF-bounded client for one directory: public
// addresses, plus the private networks the operator listed for it, and its
// internal CA when one is named. The TLS configuration comes from the crypto
// boundary; only its dial path is replaced by the resolved-address guard, as
// the external CA clients do.
func scimWritebackClient(target scimWritebackTarget) (*http.Client, error) {
	opts := netsec.SafeClientOptions{AllowPrivateCIDRs: target.privateCIDRs}
	client := netsec.SafeClientWithOptions(scimWritebackTimeout, opts)
	if len(target.rootPEM) == 0 {
		return client, nil
	}
	safe := netsec.SafeTransportWithOptions(opts)
	trusted, err := mtls.HTTPTransportForServerName(target.rootPEM, "")
	if err != nil {
		return nil, err
	}
	trusted.DialContext = safe.DialContext
	trusted.DialTLSContext = nil
	trusted.TLSHandshakeTimeout = safe.TLSHandshakeTimeout
	trusted.ResponseHeaderTimeout = safe.ResponseHeaderTimeout
	// An operator-pinned root is still subject to the runtime distrust list.
	client.Transport = trust.HardenTransport(trusted)
	return client, nil
}

func scimWritebackLoopback(endpoint string) bool {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return false
	}
	host := parsed.Hostname()
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// scimWritebackRefused records a closed reason for failing to confirm a write.
// A directory may have applied the PATCH before a later readback failed.
type scimWritebackRefused struct {
	detail string
	local  bool // this step was refused before sending its request
}

func (e scimWritebackRefused) Error() string { return e.detail }

func (w *scimWriteback) Deliver(ctx context.Context, m orchestrator.Message) error {
	var intent orchestrator.SCIMWritebackIntent
	if err := json.Unmarshal(m.Payload, &intent); err != nil || strings.TrimSpace(intent.Subject) == "" {
		return orchestrator.DefiniteNoEffect(errors.New("enterpriseauth: scim.writeback row names no subject"))
	}
	target, ok := w.targets[m.TenantID]
	if !ok {
		return orchestrator.DefiniteNoEffect(errors.New("enterpriseauth: this tenant's SCIM token names no writeback endpoint"))
	}
	if w.deps.Store == nil || w.deps.Orchestrator == nil {
		return errors.New("enterpriseauth: SCIM writeback is not wired to the store")
	}
	member, err := w.deps.Store.GetTenantMember(ctx, m.TenantID, intent.Subject)
	if err != nil {
		return orchestrator.DefiniteNoEffect(fmt.Errorf("enterpriseauth: writeback member is not inventoried: %w", err))
	}
	if member.SCIM == nil {
		return orchestrator.DefiniteNoEffect(errors.New("enterpriseauth: writeback member is not directory-owned"))
	}
	recorded := projections.SCIMWritebackRecorded{
		Subject: member.Subject, UserName: member.SCIM.UserName, Change: intent.Change,
		Active: member.Status == "active", SourceEventID: intent.SourceEventID,
	}
	// An offboarded member keeps the last roles for local history. Even a
	// grant that waited in the queue must send only the current assignments.
	if recorded.Active {
		recorded.Roles = append([]string(nil), member.Roles...)
	}
	directoryID, err := w.writeUser(ctx, target, member.SCIM, recorded.Active, recorded.Roles)
	recorded.DirectoryUserID = directoryID
	var refused scimWritebackRefused
	switch {
	case err == nil:
		recorded.Status, recorded.Detail = "written", "directory user updated and read back"
	case errors.As(err, &refused):
		recorded.Status, recorded.Detail = "refused", refused.detail
	default:
		// Transient: nothing is recorded yet, the outbox retries.
		return err
	}
	if err := w.deps.Orchestrator.RecordSCIMWriteback(ctx, m.TenantID, recorded); err != nil {
		return err
	}
	if recorded.Status == "refused" {
		failure := errors.New("enterpriseauth: directory writeback refused: " + recorded.Detail)
		// Only a local refusal before lookup proves that no request went out.
		// Once the directory answered, even a blocked readback can follow an
		// applied change. Preserve the existing audit verdict without claiming
		// that the external account stayed unchanged.
		if refused.local && directoryID == "" {
			return orchestrator.DefiniteNoEffect(failure)
		}
		return orchestrator.CommandFailure(failure, true)
	}
	return nil
}

// writeUser finds the directory's User, patches it, and reads it back.
func (w *scimWriteback) writeUser(ctx context.Context, target scimWritebackTarget, identity *store.SCIMIdentity, active bool, roles []string) (string, error) {
	attribute, value := "userName", identity.UserName
	if target.SubjectAttribute == "externalId" {
		attribute, value = "externalId", identity.ExternalID
	}
	binding := identity.SubjectAttribute
	if binding == "" {
		binding = "userName"
	}
	if binding != attribute {
		return "", scimWritebackRefused{local: true, detail: "member and directory use different SCIM subject attributes"}
	}
	if strings.TrimSpace(value) == "" {
		return "", scimWritebackRefused{local: true, detail: "member has no " + attribute + " to find in the directory"}
	}
	// RFC 7644 section 3.4.2.2 defines a string filter operand as a JSON
	// string. Encode it before URL encoding so literal backslashes survive.
	literal, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	filter := attribute + " eq " + string(literal)
	var list scim.ListResponse
	if err := w.call(ctx, target, http.MethodGet, "/Users?filter="+url.QueryEscape(filter), nil, &list); err != nil {
		return "", err
	}
	if list.TotalResults != 1 || len(list.Resources) != 1 {
		return "", scimWritebackRefused{detail: fmt.Sprintf("directory returned %d users for the member's %s; exactly one is required", list.TotalResults, attribute)}
	}
	resource, _ := json.Marshal(list.Resources[0])
	var found struct {
		ID         string `json:"id"`
		UserName   string `json:"userName"`
		ExternalID string `json:"externalId"`
	}
	if json.Unmarshal(resource, &found) != nil || strings.TrimSpace(found.ID) == "" {
		return "", scimWritebackRefused{detail: "directory user carries no id"}
	}
	// A single result alone cannot establish that the directory honored
	// the filter. RFC 7643 gives externalId exact case and userName
	// case-insensitive comparison.
	matches := strings.EqualFold(found.UserName, value)
	if attribute == "externalId" {
		matches = found.ExternalID == value
	}
	if !matches {
		return "", scimWritebackRefused{detail: "directory lookup did not confirm the member's " + attribute}
	}
	roleValues := make([]map[string]any, 0, len(roles))
	for _, role := range roles {
		roleValues = append(roleValues, map[string]any{"value": role, "type": "trstctl"})
	}
	patch := map[string]any{
		"schemas": []string{scim.SchemaPatchOp},
		"Operations": []map[string]any{
			{"op": "replace", "path": "active", "value": active},
			{"op": "replace", "path": "roles", "value": roleValues},
		},
	}
	body, err := json.Marshal(patch)
	if err != nil {
		return found.ID, err
	}
	var patched directoryUser
	if err := w.call(ctx, target, http.MethodPatch, "/Users/"+url.PathEscape(found.ID), body, &patched); err != nil {
		return found.ID, err
	}
	var readback directoryUser
	if err := w.call(ctx, target, http.MethodGet, "/Users/"+url.PathEscape(found.ID), nil, &readback); err != nil {
		return found.ID, err
	}
	if readback.ID != found.ID {
		return found.ID, scimWritebackRefused{detail: "directory readback did not identify the requested user"}
	}
	if readback.Active == nil {
		return found.ID, scimWritebackRefused{detail: "directory did not confirm the user's active state"}
	}
	if *readback.Active != active {
		return found.ID, scimWritebackRefused{detail: "directory read back a different active state than written"}
	}
	if !sameRoleSet(readback.Roles, roles) {
		return found.ID, scimWritebackRefused{detail: "directory read back different roles than written"}
	}
	return found.ID, nil
}

// directoryUser is the part of the directory's User the readback compares.
type directoryUser struct {
	ID     string `json:"id"`
	Active *bool  `json:"active"`
	Roles  []struct {
		Value string `json:"value"`
	} `json:"roles,omitempty"`
}

func sameRoleSet(got []struct {
	Value string `json:"value"`
}, want []string) bool {
	have := make([]string, 0, len(got))
	for _, role := range got {
		have = append(have, role.Value)
	}
	expect := append([]string(nil), want...)
	sort.Strings(have)
	sort.Strings(expect)
	if len(have) != len(expect) {
		return false
	}
	for i := range have {
		if have[i] != expect[i] {
			return false
		}
	}
	return true
}

// call performs one SCIM request with the locked bearer. A non-2xx answer is
// a refusal with a closed phrase; a transport error is transient.
func (w *scimWriteback) call(ctx context.Context, target scimWritebackTarget, method, path string, body []byte, out any) error {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target.Endpoint+path, reader)
	if err != nil {
		return err
	}
	if err := target.bearer.use(func(bearer []byte) error {
		req.Header.Set("Authorization", "Bearer "+string(bearer))
		return nil
	}); err != nil {
		return err
	}
	req.Header.Set("Accept", scim.ContentType)
	if body != nil {
		req.Header.Set("Content-Type", scim.ContentType)
	}
	resp, err := target.client.Do(req)
	if err != nil {
		if errors.Is(err, netsec.ErrSSRFBlocked) {
			// Retrying cannot reach an address the guard refuses; the
			// operator lists the directory's network to allow it.
			reason := err.Error()
			if opErr := (*net.OpError)(nil); errors.As(err, &opErr) && opErr.Err != nil {
				reason = opErr.Err.Error()
			}
			return scimWritebackRefused{local: true, detail: fmt.Sprintf("directory %s %s: %s; a directory on a private network needs its network in auth.scim.tokens[].writeback_private_egress_cidrs", method, path, reason)}
		}
		return fmt.Errorf("enterpriseauth: directory %s %s: transport failure", method, path)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, scimWritebackMaxResponse))
	if err != nil {
		return fmt.Errorf("enterpriseauth: directory %s %s: response could not be read", method, path)
	}
	switch {
	case resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests:
		return fmt.Errorf("enterpriseauth: directory %s %s answered %d", method, path, resp.StatusCode)
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return scimWritebackRefused{detail: "directory refused the writeback bearer"}
	case resp.StatusCode == http.StatusNotFound:
		return scimWritebackRefused{detail: "directory has no such user"}
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return scimWritebackRefused{detail: fmt.Sprintf("directory answered %d to %s", resp.StatusCode, method)}
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return scimWritebackRefused{detail: "directory answer is not SCIM JSON"}
		}
	}
	return nil
}
