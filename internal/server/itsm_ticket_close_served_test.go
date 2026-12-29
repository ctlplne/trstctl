// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/outboxgc"
)

// The person who opened a ServiceNow ticket from trstctl closes it from trstctl: the ticket is
// resolved once at the instance it was opened at, a repeat changes nothing, other notes are
// refused, and an id that trstctl never opened is not found.
func TestServedServiceNowTicketCloseResolvesWhatTrstctlOpened(t *testing.T) {
	stand := &p13ServiceNow{}
	instance := httptest.NewServer(stand.handler(t))
	t.Cleanup(instance.Close)
	t.Setenv("TRSTCTL_SERVICENOW_TOKEN", "servicenow-test-token")
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.ServiceNowBindings = []api.ServiceNowBinding{{TenantID: servedTestTenant, // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
			InstanceURL:          instance.URL,
			TokenRef:             "env:TRSTCTL_SERVICENOW_TOKEN",
			AllowPrivateEndpoint: true,
			PrivateEgressCIDRs:   []string{serviceNowSinkCIDR(t, instance.URL)},
		}}
	})
	tok := seedScopedToken(t, h.store, h.tenant, "incidents:write", string(authz.PrivateEgress))

	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/itsm/servicenow/tickets", tok, "ticket-close-open", map[string]any{ // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
		"instance_url": instance.URL, "table": "incident", "token_ref": "env:TRSTCTL_SERVICENOW_TOKEN",
		"short_description": "Certificate ends soon", "correlation_id": "expiry-42", "allow_private_endpoint": true,
	})
	if status != http.StatusAccepted {
		t.Fatalf("open the ticket: status %d body %s", status, body)
	}
	var opened struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &opened); err != nil || opened.ID == "" {
		t.Fatalf("decode the opened ticket: %v %s", err, body)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}

	// The queue forgets a delivered call after a day. The ticket can be closed long after that.
	if swept, err := outboxgc.New(h.store, time.Nanosecond).Sweep(t.Context()); err != nil || swept == 0 {
		t.Fatalf("sweep the delivered calls: %d %v", swept, err)
	}

	closePath := "/api/v1/itsm/servicenow/tickets/" + opened.ID + "/close"
	status, body = secretsReqKey(t, h, http.MethodPost, closePath, tok, "ticket-close-1", map[string]any{"close_notes": "Replaced the certificate"})
	if status != http.StatusAccepted {
		t.Fatalf("close the ticket: status %d body %s", status, body)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	stand.mu.Lock()
	resolved := len(stand.incidents) == 1 && stand.incidents[0]["state"] == serviceNowResolved &&
		stand.incidents[0]["close_notes"] == "Replaced the certificate" && stand.patches == 1
	stand.mu.Unlock()
	if !resolved {
		t.Fatalf("the ticket was not resolved once with the notes: %+v patches=%d", stand.incidents, stand.patches)
	}

	if status, body = secretsReqKey(t, h, http.MethodPost, closePath, tok, "ticket-close-2", map[string]any{"close_notes": "Replaced the certificate"}); status != http.StatusAccepted {
		t.Fatalf("repeat the close: status %d body %s", status, body)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if stand.patches != 1 {
		t.Fatalf("a repeated close changed the ticket again: %d patches", stand.patches)
	}
	if status, body = secretsReqKey(t, h, http.MethodPost, closePath, tok, "ticket-close-3", map[string]any{"close_notes": "Other words"}); status != http.StatusConflict {
		t.Fatalf("other notes: status %d body %s", status, body)
	}
	if status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/itsm/servicenow/tickets/not-opened-here/close", tok, "ticket-close-4", map[string]any{"close_notes": "x"}); status != http.StatusNotFound {
		t.Fatalf("an id nobody opened: status %d body %s", status, body)
	}
}
