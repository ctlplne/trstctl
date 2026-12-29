// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
)

// A token can be limited to one authority and one rule. Its holder issues from that authority
// under that rule, without naming the rule, and does nothing else; the rule binds what the
// token gets signed even when the request does not name it.
func TestServedLimitedTokenIssuesUnderItsRuleOnly(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	operator := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "limit-operator",
		[]string{"issuers:write", "issuers:read", "certs:issue", "certs:read", "profiles:write", "profiles:read", "access:write", "access:read"})
	approver := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "limit-approver", []string{"issuers:write", "issuers:read", "certs:issue"})

	rootSpec := map[string]any{
		"common_name": "limit root", "max_path_len": 1, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"example.test"}, "extended_key_usages": []string{"serverAuth"}, "signature_algorithm": "ecdsa-p256",
	}
	ceremony := createCACeremony(t, h, operator, "create_root", "", rootSpec, 1, "limit-root-ceremony")
	approveCACeremony(t, h, approver, ceremony.ID, 1, "limit-root-approval")
	root := createRootCA(t, h, operator, ceremony.ID, rootSpec, "limit-root-create")
	otherCeremony := createCACeremony(t, h, operator, "create_root", "", rootSpec, 1, "limit-other-ceremony")
	approveCACeremony(t, h, approver, otherCeremony.ID, 1, "limit-other-approval")
	other := createRootCA(t, h, operator, otherCeremony.ID, rootSpec, "limit-other-create")

	if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/profiles", operator, "limit-rule", map[string]any{
		"name": "cluster-leaf", "spec": map[string]any{"allowed_dns_suffixes": []string{"apps.example.test"}, "max_validity": "24h"},
	}); code != http.StatusCreated {
		t.Fatalf("create the rule = %d %s", code, body)
	}

	mint := func(idem string, scopes []string, authority, rule string) (int, string, []byte) {
		t.Helper()
		code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/access/api-tokens", operator, idem, map[string]any{
			"subject": "limit-operator", "scopes": scopes, "authority_id": authority, "profile_name": rule,
		})
		var out struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(body, &out)
		return code, out.Token, body
	}

	// A limit refused: another scope beside it, either half missing, or something that does not exist.
	for name, c := range map[string]struct {
		scopes          []string
		authority, rule string
		say             string
	}{
		"another scope":     {[]string{"certs:issue", "certs:read"}, root.ID, "cluster-leaf", "exactly certs:issue"},
		"no rule":           {[]string{"certs:issue"}, root.ID, "", "both"},
		"no authority":      {[]string{"certs:issue"}, "", "cluster-leaf", "both"},
		"unknown authority": {[]string{"certs:issue"}, "00000000-0000-4000-8000-000000000001", "cluster-leaf", "does not exist"},
		"unknown rule":      {[]string{"certs:issue"}, root.ID, "no-such-rule", "not active"},
	} {
		code, _, body := mint("limit-refused-"+strings.ReplaceAll(name, " ", "-"), c.scopes, c.authority, c.rule)
		if code != http.StatusUnprocessableEntity || !strings.Contains(string(body), c.say) {
			t.Fatalf("%s: = %d %s; want 422 saying %q", name, code, body, c.say)
		}
	}

	code, token, body := mint("limit-token", []string{"certs:issue"}, root.ID, "cluster-leaf")
	if code != http.StatusCreated || token == "" {
		t.Fatalf("mint the limited token = %d %s", code, body)
	}
	var minted struct {
		ID          string `json:"id"`
		AuthorityID string `json:"authority_id"`
		ProfileName string `json:"profile_name"`
	}
	if err := json.Unmarshal(body, &minted); err != nil || minted.AuthorityID != root.ID || minted.ProfileName != "cluster-leaf" {
		t.Fatalf("the new token does not show its limit: %v %s", err, body)
	}
	stored, err := h.store.GetAPIToken(context.Background(), h.tenant, minted.ID)
	if err != nil || stored.LimitAuthorityID != root.ID || stored.LimitProfileName != "cluster-leaf" {
		t.Fatalf("the read model does not hold the limit: %+v %v", stored, err)
	}
	code, body = doBearer(t, h.ts, http.MethodGet, "/api/v1/access/api-tokens", operator, "", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"authority_id":"`+root.ID+`"`) || !strings.Contains(string(body), `"profile_name":"cluster-leaf"`) {
		t.Fatalf("the token list does not show the limit: %d %s", code, body)
	}

	csr := func(name string) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: hierarchyLeafCSR(t, name)}))
	}
	issue := func(authority, name, idem string, extra map[string]any) (int, []byte) {
		body := map[string]any{"csr_pem": csr(name), "ttl_seconds": 3600}
		for k, v := range extra {
			body[k] = v
		}
		return doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+authority+"/issue", token, idem, body)
	}

	// The rule binds the names although the request names no rule.
	if code, body := issue(root.ID, "web.apps.example.test", "limit-inside", nil); code != http.StatusCreated {
		t.Fatalf("a name inside the rule = %d %s; want 201", code, body)
	}
	if code, body := issue(root.ID, "web.other.example.test", "limit-outside", nil); code != http.StatusBadRequest || !strings.Contains(string(body), "web.other.example.test") {
		t.Fatalf("a name the rule refuses = %d %s; want 400 naming it", code, body)
	}
	if code, body := issue(root.ID, "web.apps.example.test", "limit-too-long", map[string]any{"ttl_seconds": 7 * 24 * 3600}); code/100 == 2 {
		t.Fatalf("a lifetime beyond the rule was issued: %d %s", code, body)
	}
	// Another rule and another authority are refused with 403, naming what the token is for.
	if code, body := issue(root.ID, "web.apps.example.test", "limit-other-rule", map[string]any{"profile_name": "anything"}); code != http.StatusForbidden || !strings.Contains(string(body), "cluster-leaf") {
		t.Fatalf("another rule = %d %s; want 403 naming cluster-leaf", code, body)
	}
	if code, body := issue(other.ID, "web.apps.example.test", "limit-other-ca", nil); code != http.StatusForbidden {
		t.Fatalf("another authority = %d %s; want 403", code, body)
	}
	// Evaluating asks the same question without signing.
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+root.ID+"/issue/evaluate", token, "", map[string]any{
		"csr_pem": csr("web.other.example.test"), "ttl_seconds": 3600,
	})
	if code != http.StatusOK || !strings.Contains(string(body), `"allowed":false`) {
		t.Fatalf("evaluating a name the rule refuses = %d %s; want it refused", code, body)
	}
	// Nothing else is reachable.
	for _, path := range []string{"/api/v1/ca/authorities", "/api/v1/profiles", "/api/v1/access/api-tokens", "/api/v1/certificates"} {
		if code, body := doBearer(t, h.ts, http.MethodGet, path, token, "", nil); code != http.StatusForbidden {
			t.Fatalf("GET %s with the limited token = %d %s; want 403", path, code, body)
		}
	}
	// A limited token cannot mint a wider one.
	if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/access/api-tokens", token, "limit-widen", map[string]any{
		"subject": "limit-operator", "scopes": []string{"certs:issue"},
	}); code != http.StatusForbidden {
		t.Fatalf("a limited token minted a token = %d %s; want 403", code, body)
	}

	// A rule that is retired later: the token issues nothing, and says why.
	if err := h.store.WithTenant(context.Background(), h.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE certificate_profiles SET active = false WHERE tenant_id = $1 AND name = $2`, h.tenant, "cluster-leaf")
		return err
	}); err != nil {
		t.Fatalf("retire the rule: %v", err)
	}
	if code, body := issue(root.ID, "web.apps.example.test", "limit-retired", nil); code/100 == 2 || !strings.Contains(string(body), "cluster-leaf") || !strings.Contains(string(body), "retired") {
		t.Fatalf("a retired rule = %d %s; want a refusal that names the rule and says it is retired", code, body)
	}
}

// When an authority is replaced by its successor, requests that still name the old one are
// routed to the new one. A token limited to the line keeps working for both ends of it and for
// no other authority.
func TestServedLimitedTokenFollowsItsAuthorityThroughARotation(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	operator := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "line-operator",
		[]string{"issuers:write", "issuers:read", "certs:issue", "profiles:write", "profiles:read", "access:write"})
	approver := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "line-approver", []string{"issuers:write", "issuers:read", "certs:issue"})

	rootSpec := map[string]any{
		"common_name": "line root", "max_path_len": 1, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"example.test"}, "extended_key_usages": []string{"serverAuth"}, "signature_algorithm": "ecdsa-p256",
	}
	rootCeremony := createCACeremony(t, h, operator, "create_root", "", rootSpec, 1, "line-root-ceremony")
	approveCACeremony(t, h, approver, rootCeremony.ID, 1, "line-root-approval")
	root := createRootCA(t, h, operator, rootCeremony.ID, rootSpec, "line-root-create")
	intermediate := func(name string) servedCAAuthority {
		spec := map[string]any{
			"common_name": name, "ttl_seconds": int64((180 * 24 * time.Hour).Seconds()),
			"permitted_dns_domains": []string{"example.test"}, "extended_key_usages": []string{"serverAuth"}, "signature_algorithm": "ecdsa-p256",
		}
		c := createCACeremony(t, h, operator, "create_intermediate", root.ID, spec, 1, name+"-ceremony")
		approveCACeremony(t, h, approver, c.ID, 1, name+"-approval")
		return createIntermediateCA(t, h, operator, c.ID, root.ID, spec, name+"-create")
	}
	oldCA, successor, stranger := intermediate("line old"), intermediate("line new"), intermediate("line stranger")
	if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/profiles", operator, "line-rule", map[string]any{
		"name": "line-leaf", "spec": map[string]any{"allowed_dns_suffixes": []string{"example.test"}, "max_validity": "24h"},
	}); code != http.StatusCreated {
		t.Fatalf("create the rule = %d %s", code, body)
	}
	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/access/api-tokens", operator, "line-token", map[string]any{
		"subject": "line-operator", "scopes": []string{"certs:issue"}, "authority_id": oldCA.ID, "profile_name": "line-leaf",
	})
	var minted struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &minted); code != http.StatusCreated || err != nil || minted.Token == "" {
		t.Fatalf("mint the limited token = %d %s", code, body)
	}
	if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+oldCA.ID+"/rotate", operator, "line-rotate", map[string]any{
		"successor_id": successor.ID, "reason": "rotate the line",
	}); code != http.StatusOK {
		t.Fatalf("rotate = %d %s", code, body)
	}
	issue := func(authority, idem string) int {
		code, _ := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+authority+"/issue", minted.Token, idem, map[string]any{
			"csr_pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: hierarchyLeafCSR(t, "web.example.test")})), "ttl_seconds": 3600,
		})
		return code
	}
	if got := issue(oldCA.ID, "line-old"); got != http.StatusCreated {
		t.Fatalf("naming the old authority after its rotation = %d; want 201, routed to the successor", got)
	}
	if got := issue(successor.ID, "line-new"); got != http.StatusCreated {
		t.Fatalf("naming the successor = %d; want 201, it is the same line", got)
	}
	if got := issue(stranger.ID, "line-stranger"); got != http.StatusForbidden {
		t.Fatalf("naming an authority of another line = %d; want 403", got)
	}
}
