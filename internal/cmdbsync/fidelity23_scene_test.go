// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// Reproduce the external consequence, not only the duration calculation. An
// accepted huge delay must leave the item untouched through another scheduling
// attempt, rather than immediately consuming the fixture's next allowed call.
func TestFidelity23Huge429PausesInstance(t *testing.T) {
	seconds, err := strconv.Atoi("9223372037")
	if err != nil {
		t.Skip("this external scheduling probe needs a 64-bit fixture counter")
	}
	w := newWorld(t)
	sn := startStandIn(t, "127.0.0.1:0")
	i := w.configure(sn, w.settings(sn, "fidelity23 huge rate delay"))
	sn.set(func(s *standIn) { s.limited, s.retryAfter = 1, seconds })
	w.certificate("fidelity23-rate.example.test", nil)
	w.run()
	w.run()
	state := w.instance(i.ID)
	if sn.written() != 0 || state.PausedUntil == nil || !state.PausedUntil.After(w.s.now().Add(23*time.Hour)) {
		t.Fatalf("huge Retry-After was bypassed: writes=%d, pause=%v", sn.written(), state.PausedUntil)
	}
}

// This reader does not use the connector client. It follows the vendor's Table
// GET shape over a separate HTTPS connection, then inspects stored target state.
func fidelity23Read(t *testing.T, target *standIn) []map[string]string {
	t.Helper()
	transport, err := mtls.HTTPTransportForServerName([]byte(target.CA), "")
	if err != nil {
		t.Fatal(err)
	}
	defer transport.CloseIdleConnections()
	reader := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	req, err := http.NewRequestWithContext(t.Context(), "GET", target.URL+tableRoute+"?sysparm_display_value=false&sysparm_no_count=false", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "application/json")
	switch target.authProfile {
	case AuthAPIKey:
		req.Header.Set("x-sn-apikey", target.password)
	case AuthBearer:
		req.Header.Set("Authorization", "Bearer "+target.password)
	default:
		req.SetBasicAuth(target.username, target.password)
	}
	response, err := reader.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != 200 {
		t.Fatalf("independent target read returned %d", response.StatusCode)
	}
	var body struct{ Result []map[string]string }
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&body); err != nil {
		t.Fatal(err)
	}
	return body.Result
}

// Both destinations share a tenant's correlation IDs but have separate state,
// credentials, approvals and outbox lanes. This is vendor-SIM with real PG/NATS.
func TestFidelity23TwoApprovedInstances(t *testing.T) {
	w := newWorld(t)
	table, instance := startStandIn(t, "127.0.0.1:0"), startStandIn(t, "127.0.0.1:0")
	table.authProfile, instance.authProfile = AuthAPIKey, AuthBearer
	current := w.certificate("fidelity23.example.test", nil)
	adopted := table.seed(map[string]string{"fingerprint": current.Fingerprint, "name": "Customer asset name", "comments": "Customer note"})
	a := w.settings(table, "fidelity23 update")
	a.API, a.Auth, a.CheckMinutes = APITable, AuthAPIKey, 5
	a.Fields = DefaultFields()
	a.Fields[0].Ownership = OwnerCustomer
	a.Fields = append(a.Fields, Field{Column: "comments", Ownership: OwnerNobody})
	b := w.settings(instance, "fidelity23 links")
	b.API, b.Auth, b.Mode, b.CheckMinutes = APIInstance, AuthBearer, ModeLink, 5
	b.RelationType = strings.Repeat("d", 32)
	left, right := w.configure(table, a), w.configure(instance, b)
	if table.written()+instance.written() != 0 {
		t.Fatal("configuration, preview or approval wrote before the worker")
	}
	w.run()
	check := func(cert store.Certificate, count int) {
		t.Helper()
		l, r := fidelity23Read(t, table), fidelity23Read(t, instance)
		if len(l) != 1 || l[0]["sys_id"] != adopted || l[0]["fingerprint"] != cert.Fingerprint ||
			l[0]["name"] != "Customer asset name" || l[0]["comments"] != "Customer note" {
			t.Fatal("update destination lost the original CI, current certificate or protected fields")
		}
		if len(r) != count || r[len(r)-1]["fingerprint"] != cert.Fingerprint || len(instance.relations) != count-1 {
			t.Fatalf("link destination has %d CIs and %d links, expected %d CIs", len(r), len(instance.relations), count)
		}
		if l[0][correlationField] != r[0][correlationField] {
			t.Fatal("same initial item did not retain its tenant-scoped key on both destinations")
		}
		for _, row := range r[:len(r)-1] {
			if row["state"] != "retired" {
				t.Fatal("a replaced certificate stayed active in link mode")
			}
		}
	}
	check(current, 1)
	for cycle := 1; cycle <= 2; cycle++ {
		current = w.certificate("fidelity23.example.test", &current)
		w.ahead += 2 * time.Minute
		w.run()
		check(current, cycle+1)
	}
	t.Log("two unattended successor cycles independently read back on both destinations")

	// One outage must not consume the other destination's work lane.
	beforeRight := instance.written()
	instance.set(func(s *standIn) { s.down = true })
	current = w.certificate("fidelity23.example.test", &current)
	w.ahead += 2 * time.Minute
	w.run()
	if only(t, table)["fingerprint"] != current.Fingerprint || instance.written() != beforeRight || w.instance(right.ID).PausedUntil == nil {
		t.Fatal("outage either blocked the healthy instance or wrote through the failed one")
	}
	instance.set(func(s *standIn) { s.down, s.limited, s.retryAfter = false, 1, 120 })
	w.ahead += 16 * time.Minute
	w.run()
	if !strings.Contains(w.instance(right.ID).LastError, "Rate limit") || instance.written() != beforeRight {
		t.Fatal("rate-limit refusal did not pause the failed destination without writes")
	}
	requests := instance.requests
	w.ahead += time.Minute
	w.run()
	if instance.requests != requests {
		t.Fatal("the worker retried before Retry-After elapsed")
	}
	w.ahead += 61 * time.Second
	w.run()
	check(current, 4)
	t.Log("outage, per-instance progress, 429 wait and automatic recovery independently read back")

	// A customer's edit survives renewal; an old overwrite decision cannot cover
	// another edit that happens before dispatch.
	table.edit(adopted, "state", "retired")
	w.ahead += 2 * time.Hour
	w.run()
	item := w.items(left.ID)[0]
	if item.Status != StatusConflict {
		t.Fatal("scheduled read missed a customer edit")
	}
	_, err := w.s.Decide(w.ctx, w.tenant, left.ID, item.ItemID, Decision{Field: "state", Decision: DecideOverwrite, Reason: "Checked the observed edit"})
	w.must(err)
	table.edit(adopted, "state", "revoked")
	w.run()
	item = w.items(left.ID)[0]
	if item.Status != StatusConflict || only(t, table)["state"] != "revoked" {
		t.Fatal("an earlier decision overwrote a later customer edit")
	}
	_, err = w.s.Decide(w.ctx, w.tenant, left.ID, item.ItemID, Decision{Field: "state", Decision: DecideOverwrite, Reason: "Checked the newer edit"})
	w.must(err)
	w.run()
	if only(t, table)["state"] != "issued" || w.items(left.ID)[0].Status != StatusSynced {
		t.Fatal("a fresh explicit overwrite did not recover")
	}

	// Expired/replaced bearer material stops only its instance. Credential
	// replacement resumes that approved identity without doubling target rows.
	instance.set(func(s *standIn) { s.password = "fidelity23-replacement" })
	current = w.certificate("fidelity23.example.test", &current)
	w.ahead += 2 * time.Minute
	w.run()
	if !strings.Contains(w.instance(right.ID).LastError, "401") || only(t, table)["fingerprint"] != current.Fingerprint {
		t.Fatal("expired bearer credential was not isolated")
	}
	_, err = w.s.SetCredential(w.ctx, w.tenant, right.ID, []byte("fidelity23-replacement"))
	w.must(err)
	w.run()
	check(current, 5)

	// Repeated and old events are inputs to present-state reconciliation.
	writes := table.written() + instance.written()
	w.must(w.log.Replay(w.ctx, 0, func(event events.Event) error {
		if event.Type == "certificate.recorded" || event.Type == "certificate.superseded" {
			return w.orch.RecordCertificateEvent(w.ctx, event)
		}
		return nil
	}))
	w.run()
	if table.written()+instance.written() != writes {
		t.Fatal("duplicate or old lifecycle events caused another remote mutation")
	}
	w.must(w.orch.RevokeCertificate(w.ctx, w.tenant, current.Fingerprint, current.Serial, "keyCompromise", time.Now()))
	w.run()
	if fidelity23Read(t, table)[0]["state"] != "revoked" || fidelity23Read(t, instance)[4]["state"] != "revoked" {
		t.Fatal("revocation state did not reach the exact current certificate at both destinations")
	}
	beforeLeft := table.written()
	_, err = w.s.Disable(w.ctx, w.tenant, left.ID)
	w.must(err)
	w.restart()
	w.certificate("fidelity23-after-stop.example.test", nil)
	w.run()
	if table.written() != beforeLeft || len(fidelity23Read(t, table)) != 1 || len(fidelity23Read(t, instance)) != 6 {
		t.Fatal("restart lost the stop or stopped the independent destination")
	}
	_, err = w.s.Remove(w.ctx, w.tenant, left.ID)
	w.must(err)
	if len(fidelity23Read(t, table)) != 1 {
		t.Fatal("local removal deleted the remote CI")
	}
	t.Logf("completed approved two-instance scene; target writes table=%d cmdb_instance=%d, replacement links=%d", table.written(), instance.written(), len(instance.relations))
}
