// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/branding"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/slackapp"
	"trstctl.com/trstctl/internal/store"
)

// n8SlackStandIn plays Slack's Web API from its reference: the OAuth code
// exchange, the channel list, posting and updating messages, and a channel's
// history with each message's metadata (N8-L1).
type n8SlackStandIn struct {
	*httptest.Server
	mu      sync.Mutex
	posts   []map[string]any
	updates []map[string]any
	// views are the modals opened (views.open, N8-L2).
	views []map[string]any
	// scope is what the code exchange says the workspace granted.
	scope string
	// dropPostAnswers keeps that many posts while dropping the connection
	// before their answer, as a network or a crash would.
	dropPostAnswers int
	historyReads    int
}

func newN8SlackStandIn(t *testing.T) *n8SlackStandIn {
	s := &n8SlackStandIn{scope: slackapp.BotScopes}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		switch r.URL.Path {
		case "/api/oauth.v2.access":
			id, secret, ok := r.BasicAuth()
			if err := r.ParseForm(); err != nil || !ok || id != "n8-client" || secret != "n8-client-secret" || r.PostForm.Get("code") != "n8-code" {
				_, _ = fmt.Fprint(w, `{"ok":false,"error":"invalid_code"}`)
				return
			}
			_, _ = fmt.Fprintf(w, `{"ok":true,"token_type":"bot","access_token":"xoxb-n8-bot-token","bot_user_id":"U0BOT","app_id":"A0N8","scope":%q,"team":{"id":"T0N8TEAM","name":"N8 Workspace"}}`, s.scope)
		case "/api/conversations.list":
			if r.Header.Get("Authorization") != "Bearer xoxb-n8-bot-token" {
				_, _ = fmt.Fprint(w, `{"ok":false,"error":"invalid_auth"}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"ok":true,"channels":[{"id":"C0SECURITY","name":"security-approvals","is_member":true}]}`)
		case "/api/chat.postMessage", "/api/chat.update":
			if r.Header.Get("Authorization") != "Bearer xoxb-n8-bot-token" {
				_, _ = fmt.Fprint(w, `{"ok":false,"error":"invalid_auth"}`)
				return
			}
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if r.URL.Path == "/api/chat.update" {
				s.updates = append(s.updates, body)
				_, _ = fmt.Fprint(w, `{"ok":true}`)
				return
			}
			body["ts"] = fmt.Sprintf("1762246800.00%04d", len(s.posts)+1)
			s.posts = append(s.posts, body)
			if s.dropPostAnswers > 0 {
				s.dropPostAnswers--
				if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
					_ = conn.Close()
				}
				return
			}
			_, _ = fmt.Fprintf(w, `{"ok":true,"channel":"%v","ts":"%v"}`, body["channel"], body["ts"])
		case "/api/views.open":
			if r.Header.Get("Authorization") != "Bearer xoxb-n8-bot-token" {
				_, _ = fmt.Fprint(w, `{"ok":false,"error":"invalid_auth"}`)
				return
			}
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["trigger_id"] == "" || body["trigger_id"] == nil {
				_, _ = fmt.Fprint(w, `{"ok":false,"error":"invalid_trigger"}`)
				return
			}
			s.views = append(s.views, body)
			_, _ = fmt.Fprint(w, `{"ok":true,"view":{"id":"V0N8L2"}}`)
		case "/api/conversations.history":
			if r.Header.Get("Authorization") != "Bearer xoxb-n8-bot-token" {
				_, _ = fmt.Fprint(w, `{"ok":false,"error":"invalid_auth"}`)
				return
			}
			if !strings.Contains(s.scope, "channels:history") {
				_, _ = fmt.Fprint(w, `{"ok":false,"error":"missing_scope"}`)
				return
			}
			s.historyReads++
			q := r.URL.Query()
			messages := []map[string]any{}
			for i := len(s.posts) - 1; i >= 0; i-- {
				post := s.posts[i]
				if post["channel"] != q.Get("channel") {
					continue
				}
				m := map[string]any{"type": "message", "ts": post["ts"], "app_id": "A0N8", "bot_id": "B0N8", "text": post["text"]}
				if meta, ok := post["metadata"]; ok && q.Get("include_all_metadata") == "true" {
					m["metadata"] = meta
				}
				messages = append(messages, m)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "messages": messages, "has_more": false})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

// N8: an operator installs trstctl's Slack app through Slack's consent screen
// (the bot token sealed, the state single-use), picks the approval channel
// from the channels the app sees, and members link their Slack users with a
// one-time code typed into Slack. An approval request is posted with Approve
// and Deny buttons; a press decides it through the API's own approval route as
// the linked member — the requester's own press is refused, an unlinked
// user's press is refused, a request Slack did not sign is refused — and the
// message is updated with the outcome.
func TestServedSlackAppApprovesFromButtonsN8(t *testing.T) {
	stand := newN8SlackStandIn(t)
	signing := []byte("n8-signing-secret")
	t.Setenv("TRSTCTL_N8_CLIENT_SECRET", "n8-client-secret")
	t.Setenv("TRSTCTL_N8_SIGNING", string(signing))
	slackCfg := config.SlackAppConfig{ClientID: "n8-client", ClientSecretRef: "env:TRSTCTL_N8_CLIENT_SECRET", SigningSecretRef: "env:TRSTCTL_N8_SIGNING", // #nosec G101 -- env: references to test-only values, no credential (CWE-798)
		APIBase: stand.URL, PublicURL: "https://trstctl.example.test", AllowPrivateAPI: true, PrivateEgressCIDRs: []string{"127.0.0.1/32"}}
	if err := slackCfg.Validate(); err != nil {
		t.Fatalf("the Slack app as configured: %v", err)
	}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.RequireApproval, d.RequiredApprovals = true, 1
		d.SlackApp = slackCfg
	})
	// MSP-1: the tenant is white-labeled, so its approval messages end with
	// "Powered by trstctl", posted and decided alike.
	branding.SetSource(tenantBrandSource{tenant: h.tenant, brand: branding.Brand{ProductName: "Northwind Managed PKI"}})
	t.Cleanup(func() { branding.SetSource(nil) })
	admin := seedRoleGrantingTokenSubject(t, h.store, h.tenant, "slack-admin@example.test", "operator",
		string(authz.ConnectorsRead), string(authz.ConnectorsWrite), string(authz.AccessWrite), string(authz.AccessRead), "access:role.assign")
	requester := seedScopedTokenSubject(t, h.store, h.tenant, "slack-requester@example.test",
		string(authz.OwnersWrite), string(authz.IdentitiesWrite), string(authz.CertsRequest), string(authz.CertsIssue), string(authz.IdentitiesRead))
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "slack-reviewer@example.test", string(authz.CertsIssue), string(authz.IdentitiesRead))
	call := func(token, method, path, key string, body any, want int) []byte {
		t.Helper()
		status, raw := secretsReqKey(t, h, method, path, token, key, body)
		if status != want {
			t.Fatalf("%s %s = %d, want %d: %s", method, path, status, want, raw)
		}
		return raw
	}
	public := func(method, path string, header http.Header, body string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(method, h.ts.URL+path, strings.NewReader(body))
		for k, v := range header {
			req.Header[k] = v
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		resp, err := h.ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(raw)
	}
	signed := func(path string, form url.Values) (int, string) {
		body := form.Encode()
		return public(http.MethodPost, path, slackapp.Sign(signing, time.Now(), []byte(body)), body)
	}

	// Install: the consent URL's state comes back once with Slack's code.
	var start struct {
		AuthorizeURL string `json:"authorize_url"`
	}
	if err := json.Unmarshal(call(admin, http.MethodPost, "/api/v1/integrations/slack/install", "n8-install", map[string]any{}, http.StatusOK), &start); err != nil {
		t.Fatal(err)
	}
	consent, err := url.Parse(start.AuthorizeURL)
	if err != nil || consent.Query().Get("redirect_uri") != "https://trstctl.example.test/integrations/slack/oauth/callback" {
		t.Fatalf("authorize URL = %s", start.AuthorizeURL)
	}
	state := consent.Query().Get("state")
	callback := "/integrations/slack/oauth/callback?code=n8-code&state=" + url.QueryEscape(state)
	// C0458: following the redirect only asks for confirmation naming the tenant;
	// it neither spends the state nor installs.
	if status, page := public(http.MethodGet, callback, nil, ""); status != http.StatusOK || !strings.Contains(page, `method="post"`) || strings.Contains(page, "N8 Workspace") {
		t.Fatalf("C0458 confirmation page = %d %s", status, page)
	}
	// C0458: the confirmation must come from a member of the state's tenant
	// who may manage connectors. A post with no session or token, one from a
	// member without connectors:write, and a browser post another site sent
	// are refused, and none of them spends the state.
	as := func(token string) http.Header { return http.Header{"Authorization": {"Bearer " + token}} }
	if status, page := public(http.MethodPost, callback, nil, ""); status != http.StatusForbidden || strings.Contains(page, "N8 Workspace") {
		t.Fatalf("C0458 unauthenticated confirmation = %d %s", status, page)
	}
	if status, _ := public(http.MethodPost, callback, as(reviewer), ""); status != http.StatusForbidden {
		t.Fatalf("C0458 confirmation without connectors:write = %d, want 403", status)
	}
	if status, _ := public(http.MethodPost, callback, http.Header{"Sec-Fetch-Site": {"cross-site"}}, ""); status != http.StatusForbidden {
		t.Fatalf("C0458 cross-site confirmation = %d, want 403", status)
	}
	if status, page := public(http.MethodPost, callback, as(admin), ""); status != http.StatusOK || !strings.Contains(page, "N8 Workspace") {
		t.Fatalf("callback = %d %s", status, page)
	}
	if status, _ := public(http.MethodPost, callback, as(admin), ""); status != http.StatusBadRequest {
		t.Fatalf("a replayed state = %d, want 400", status)
	}
	if strings.Contains(string(call(admin, http.MethodGet, "/api/v1/integrations/slack", "", nil, http.StatusOK)), "xoxb") || h.logContains(t, "xoxb-n8-bot-token") {
		t.Fatal("the bot token reached the API or the event log")
	}
	call(admin, http.MethodPut, "/api/v1/integrations/slack/approval-channel", "n8-channel", map[string]any{"channel_id": "C0NOTSEEN"}, http.StatusBadGateway)
	status := call(admin, http.MethodPut, "/api/v1/integrations/slack/approval-channel", "n8-channel-2", map[string]any{"channel_id": "C0SECURITY"}, http.StatusOK)
	if !strings.Contains(string(status), `"approval_channel_name":"security-approvals"`) {
		t.Fatalf("status after the channel pick = %s", status)
	}

	// Members link their Slack users by typing a one-time code into Slack.
	for _, subject := range []string{"slack-reviewer@example.test", "slack-requester@example.test"} {
		member := func() (int, []byte) {
			return secretsReqKey(t, h, http.MethodPut, "/api/v1/access/members/"+subject, admin, "n8-member-"+subject,
				map[string]any{"display_name": subject, "roles": []string{"operator"}, "source": "manual", "reason": "joins the PKI team"})
		}
		if subject == "slack-reviewer@example.test" { // nobody could approve the first one
			if status, body := member(); status != http.StatusOK {
				t.Fatalf("first member = %d %s", status, body)
			}
			continue
		}
		afterASecondPerson(t, h.ts, member, seedScopedTokenSubject(t, h.store, h.tenant, "slack-reviewer@example.test", "access:write"))
	}
	link := func(token, slackUser string) {
		t.Helper()
		var code struct {
			Code string `json:"code"`
		}
		if err := json.Unmarshal(call(token, http.MethodPost, "/api/v1/integrations/slack/link-codes", "n8-link-"+slackUser, map[string]any{}, http.StatusCreated), &code); err != nil || code.Code == "" {
			t.Fatalf("link code: %v", err)
		}
		if status, answer := signed("/integrations/slack/commands", url.Values{"command": {"/trstctl"}, "text": {"link " + code.Code},
			"team_id": {"T0N8TEAM"}, "user_id": {slackUser}}); status != http.StatusOK || !strings.Contains(answer, "linked") {
			t.Fatalf("link %s = %d %s", slackUser, status, answer)
		}
		if status, answer := signed("/integrations/slack/commands", url.Values{"command": {"/trstctl"}, "text": {"link " + code.Code},
			"team_id": {"T0N8TEAM"}, "user_id": {"U0THIEF"}}); status != http.StatusOK || !strings.Contains(answer, "already used") {
			t.Fatalf("a reused link code = %d %s", status, answer)
		}
	}
	link(reviewer, "U0REVIEWER")
	link(requester, "U0REQUESTER")

	// An approval request is posted with its buttons.
	var owner, identity struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(call(requester, http.MethodPost, "/api/v1/owners", "n8-owner", map[string]any{"kind": "workload", "name": "n8-payments"}, http.StatusCreated), &owner)
	_ = json.Unmarshal(call(requester, http.MethodPost, "/api/v1/identities", "n8-identity", map[string]any{"kind": "x509_certificate", "name": "n8-api.example.test", "owner_id": owner.ID}, http.StatusCreated), &identity)
	call(requester, http.MethodPost, "/api/v1/identities/"+identity.ID+"/transitions", "n8-issue", map[string]any{"to": "issued", "reason": "n8"}, http.StatusForbidden)
	var buttons string
	for deadline := time.Now().Add(15 * time.Second); buttons == ""; {
		h.srv.dispatchOnce(context.Background())
		stand.mu.Lock()
		for _, post := range stand.posts {
			raw, _ := json.Marshal(post)
			if post["channel"] == "C0SECURITY" && strings.Contains(string(raw), `"action_id":"approve"`) {
				buttons = string(raw)
			}
		}
		stand.mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("the approval request was not posted to Slack")
		}
		time.Sleep(50 * time.Millisecond)
	}
	var post struct {
		Blocks []struct {
			Elements []struct {
				ActionID string `json:"action_id"`
				Value    string `json:"value"`
			} `json:"elements"`
		} `json:"blocks"`
	}
	_ = json.Unmarshal([]byte(buttons), &post)
	value := post.Blocks[1].Elements[0].Value
	if !strings.Contains(buttons, `{"elements":[{"text":"Powered by trstctl","type":"mrkdwn"}],"type":"context"}],"channel":"C0SECURITY"`) {
		t.Fatalf("the white-labeled tenant's approval post does not end with Powered by trstctl: %s", buttons)
	}
	// A277: the value is trstctl's signed decision; its payload names the
	// request.
	var decision struct {
		Request string `json:"r"`
	}
	if parts := strings.Split(value, "."); len(parts) != 3 {
		t.Fatalf("the button's value is not a signed decision: %s", value)
	} else if raw, err := base64.RawURLEncoding.DecodeString(parts[1]); err != nil || json.Unmarshal(raw, &decision) != nil {
		t.Fatalf("the signed decision's payload: %v", err)
	}
	requestID := decision.Request
	press := func(slackUser, action string) (int, string) {
		payload, _ := json.Marshal(map[string]any{"type": "block_actions", "team": map[string]any{"id": "T0N8TEAM"}, "user": map[string]any{"id": slackUser},
			"container": map[string]any{"channel_id": "C0SECURITY", "message_ts": "1762246800.000001"},
			"actions":   []any{map[string]any{"action_id": action, "value": value, "action_ts": "1762246801.000001"}}})
		return signed("/integrations/slack/interactions", url.Values{"payload": {string(payload)}})
	}
	if status, answer := press("U0REQUESTER", "approve"); status != http.StatusOK || !strings.Contains(answer, "refused") {
		t.Fatalf("the requester's own press = %d %s", status, answer)
	}
	if status, answer := press("U0NOBODY", "approve"); status != http.StatusOK || !strings.Contains(answer, "not linked") {
		t.Fatalf("an unlinked user's press = %d %s", status, answer)
	}
	forged, _ := json.Marshal(map[string]any{"type": "block_actions", "team": map[string]any{"id": "T0N8TEAM"}, "user": map[string]any{"id": "U0REVIEWER"},
		"actions": []any{map[string]any{"action_id": "approve", "value": value}}})
	if status, _ := public(http.MethodPost, "/integrations/slack/interactions", http.Header{"X-Slack-Request-Timestamp": {fmt.Sprint(time.Now().Unix())},
		"X-Slack-Signature": {"v0=00"}}, url.Values{"payload": {string(forged)}}.Encode()); status != http.StatusUnauthorized {
		t.Fatalf("an unsigned press = %d, want 401", status)
	}
	if status, answer := press("U0REVIEWER", "approve"); status != http.StatusOK || strings.Contains(answer, "refused") {
		t.Fatalf("the reviewer's press = %d %s", status, answer)
	}
	listed := string(call(reviewer, http.MethodGet, "/api/v1/approval-requests", "", nil, http.StatusOK))
	if !strings.Contains(listed, requestID) || !strings.Contains(listed, `"status":"approved"`) {
		t.Fatalf("approval requests after the press = %s", listed)
	}
	message, err := h.store.GetSlackApprovalMessage(t.Context(), h.tenant, requestID)
	if err != nil || message.Decision != "approve" || message.DecidedBy != "slack-reviewer@example.test" || message.SlackUserID != "U0REVIEWER" {
		t.Fatalf("recorded Slack decision = %+v %v", message, err)
	}
	stand.mu.Lock()
	updated := len(stand.updates) == 1 && strings.Contains(fmt.Sprint(stand.updates[0]["text"]), "slack-reviewer@example.test approved the request to issue n8-api.example.test (request ")
	if updated {
		decided, _ := json.Marshal(stand.updates[0]["blocks"])
		updated = strings.HasSuffix(string(decided), `{"elements":[{"text":"Powered by trstctl","type":"mrkdwn"}],"type":"context"}]`)
	}
	stand.mu.Unlock()
	if !updated {
		t.Fatalf("the message was not updated with the outcome: %v", stand.updates)
	}

	// N8-L2: Deny asks for a reason. The press opens a modal and decides
	// nothing; its submission denies the request with the reason the member
	// typed, which the requester reads in trstctl and the message shows.
	_ = json.Unmarshal(call(requester, http.MethodPost, "/api/v1/identities", "n8l2-identity", map[string]any{"kind": "x509_certificate", "name": "n8l2-api.example.test", "owner_id": owner.ID}, http.StatusCreated), &identity)
	call(requester, http.MethodPost, "/api/v1/identities/"+identity.ID+"/transitions", "n8l2-issue", map[string]any{"to": "issued", "reason": "n8l2"}, http.StatusForbidden)
	var denyValue string
	for deadline := time.Now().Add(15 * time.Second); denyValue == ""; {
		h.srv.dispatchOnce(context.Background())
		stand.mu.Lock()
		if len(stand.posts) >= 2 {
			raw, _ := json.Marshal(stand.posts[len(stand.posts)-1])
			var second struct {
				Blocks []struct {
					Elements []struct {
						ActionID string `json:"action_id"`
						Value    string `json:"value"`
					} `json:"elements"`
				} `json:"blocks"`
			}
			if json.Unmarshal(raw, &second) == nil && len(second.Blocks) > 1 && len(second.Blocks[1].Elements) == 2 && second.Blocks[1].Elements[1].ActionID == "deny" {
				denyValue = second.Blocks[1].Elements[1].Value
			}
		}
		stand.mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("the second approval request was not posted to Slack")
		}
		time.Sleep(50 * time.Millisecond)
	}
	var denied struct {
		Request string `json:"r"`
	}
	if parts := strings.Split(denyValue, "."); len(parts) != 3 {
		t.Fatalf("the deny button's value is not a signed decision: %s", denyValue)
	} else if raw, err := base64.RawURLEncoding.DecodeString(parts[1]); err != nil || json.Unmarshal(raw, &denied) != nil {
		t.Fatalf("the signed deny decision's payload: %v", err)
	}
	pressDeny, _ := json.Marshal(map[string]any{"type": "block_actions", "team": map[string]any{"id": "T0N8TEAM"}, "user": map[string]any{"id": "U0REVIEWER"},
		"trigger_id": "13345224609.n8l2", "container": map[string]any{"channel_id": "C0SECURITY", "message_ts": "1762246800.000002"},
		"actions": []any{map[string]any{"action_id": "deny", "value": denyValue, "action_ts": "1762246802.000001"}}})
	if status, answer := signed("/integrations/slack/interactions", url.Values{"payload": {string(pressDeny)}}); status != http.StatusOK || answer != "" {
		t.Fatalf("pressing Deny = %d %q; want the reason modal and no reply", status, answer)
	}
	stand.mu.Lock()
	opened := len(stand.views) == 1 && stand.views[0]["trigger_id"] == "13345224609.n8l2"
	var meta string
	if opened {
		view, _ := stand.views[0]["view"].(map[string]any)
		meta, _ = view["private_metadata"].(string)
		opened = view["callback_id"] == "trstctl_deny_reason" && strings.Contains(meta, denyValue)
	}
	stand.mu.Unlock()
	if !opened {
		t.Fatalf("pressing Deny opened %v; want the reason modal carrying the signed decision", stand.views)
	}
	if listed := string(call(reviewer, http.MethodGet, "/api/v1/approval-requests", "", nil, http.StatusOK)); !strings.Contains(listed, denied.Request) || strings.Contains(listed, `"status":"denied"`) {
		t.Fatalf("the press decided the request before its reason: %s", listed)
	}
	submit := func(reason string) (int, string) {
		payload, _ := json.Marshal(map[string]any{"type": "view_submission", "team": map[string]any{"id": "T0N8TEAM"}, "user": map[string]any{"id": "U0REVIEWER"},
			"view": map[string]any{"callback_id": "trstctl_deny_reason", "private_metadata": meta,
				"state": map[string]any{"values": map[string]any{"reason": map[string]any{"reason": map[string]any{"type": "plain_text_input", "value": reason}}}}}})
		return signed("/integrations/slack/interactions", url.Values{"payload": {string(payload)}})
	}
	if status, answer := submit("  "); status != http.StatusOK || !strings.Contains(answer, `"response_action":"errors"`) || !strings.Contains(answer, `"reason"`) {
		t.Fatalf("a blank reason = %d %s; want the error on the reason field", status, answer)
	}
	if status, answer := submit("the change window is closed"); status != http.StatusOK || answer != "" {
		t.Fatalf("submitting the reason = %d %q; want the modal closed", status, answer)
	}
	listed = string(call(reviewer, http.MethodGet, "/api/v1/approval-requests", "", nil, http.StatusOK))
	if !strings.Contains(listed, `"status":"denied"`) {
		t.Fatalf("approval requests after the denial = %s", listed)
	}
	var decidedBy, recordedDecision, recordedReason string
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `SELECT approver, decision, reason FROM operation_approval_decisions WHERE tenant_id = $1 AND request_id = $2`,
			h.tenant, denied.Request).Scan(&decidedBy, &recordedDecision, &recordedReason)
	}); err != nil || decidedBy != "slack-reviewer@example.test" || recordedDecision != "deny" || recordedReason != "the change window is closed" {
		t.Fatalf("recorded denial = %s %s %q %v; want the reviewer's deny with the typed reason", decidedBy, recordedDecision, recordedReason, err)
	}
	if status, answer := submit("the change window is closed"); status != http.StatusOK || !strings.Contains(answer, "already used") {
		t.Fatalf("a second submission = %d %s; want already used", status, answer)
	}
	stand.mu.Lock()
	deniedText := fmt.Sprint(stand.updates[len(stand.updates)-1]["text"])
	stand.mu.Unlock()
	if !strings.Contains(deniedText, "slack-reviewer@example.test denied the request to issue n8l2-api.example.test (request ") ||
		!strings.HasSuffix(deniedText, "Reason: the change window is closed") {
		t.Fatalf("the denied message reads %q", deniedText)
	}

	// C0471: a member sees and ends their own link; another member's link is
	// not theirs to end; the install's admin sees and ends any. An ended
	// link's presses no longer count as the member's.
	own := string(call(reviewer, http.MethodGet, "/api/v1/integrations/slack/links", "", nil, http.StatusOK))
	if !strings.Contains(own, `"slack_user_id":"U0REVIEWER"`) || strings.Contains(own, "U0REQUESTER") {
		t.Fatalf("C0471: the reviewer's own links = %s", own)
	}
	if all := string(call(admin, http.MethodGet, "/api/v1/integrations/slack/links", "", nil, http.StatusOK)); !strings.Contains(all, "U0REVIEWER") || !strings.Contains(all, "U0REQUESTER") {
		t.Fatalf("C0471: the admin's view of the links = %s", all)
	}
	call(reviewer, http.MethodDelete, "/api/v1/integrations/slack/links/U0REQUESTER", "c0471-other", nil, http.StatusNotFound)
	call(reviewer, http.MethodDelete, "/api/v1/integrations/slack/links/not-a-user", "c0471-bad", nil, http.StatusBadRequest)
	call(reviewer, http.MethodDelete, "/api/v1/integrations/slack/links/U0REVIEWER", "c0471-own", nil, http.StatusNoContent)
	if _, err := h.store.SlackLinkedSubject(t.Context(), h.tenant, "U0REVIEWER"); !store.IsNotFound(err) {
		t.Fatalf("C0471: the reviewer's link after removal: %v", err)
	}
	if status, answer := press("U0REVIEWER", "approve"); status != http.StatusOK || !strings.Contains(answer, "not linked") {
		t.Fatalf("C0471: a press after the link ended = %d %s", status, answer)
	}
	call(admin, http.MethodDelete, "/api/v1/integrations/slack/links/U0REQUESTER", "c0471-admin", nil, http.StatusNoContent)
	if left := string(call(admin, http.MethodGet, "/api/v1/integrations/slack/links", "", nil, http.StatusOK)); strings.Contains(left, "U0RE") {
		t.Fatalf("C0471: links after both were ended = %s", left)
	}
	if !h.logContains(t, `"slack_user_id":"U0REQUESTER","subject":"slack-requester@example.test","by":"slack-admin@example.test"`) {
		t.Fatal("C0471: ending a link left no event")
	}

	call(admin, http.MethodDelete, "/api/v1/integrations/slack", "n8-uninstall", nil, http.StatusNoContent)
	if status := string(call(admin, http.MethodGet, "/api/v1/integrations/slack", "", nil, http.StatusOK)); !strings.Contains(status, `"installed":false`) {
		t.Fatalf("status after uninstall = %s", status)
	}
	t.Logf("N8_SLACK_APP_OK request=%s", requestID)
}
