// SPDX-License-Identifier: LicenseRef-trstctl-EE

package pamcases_test

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/orchestrator"
)

// brokerRecordings serves the recording addresses over the broker's own hold code.
type brokerRecordings struct {
	api.PAMService
	api.PAMRecordingService
	f *fixture
}

func (b brokerRecordings) GetPAMRecording(ctx context.Context, tenant, session string) (api.PAMRecording, error) {
	rec, err := b.f.st.GetPAMRecording(ctx, tenant, session)
	return api.PAMRecording{SessionID: session, Status: rec.Status, LegalHold: rec.LegalHold, LegalHoldReason: rec.LegalHoldReason}, err
}

func (b brokerRecordings) SetPAMRecordingLegalHold(ctx context.Context, tenant, session, actor string, hold bool, reason string) (api.PAMRecording, error) {
	if err := b.f.rec.SetLegalHold(ctx, tenant, session, actor, hold, reason); err != nil {
		return api.PAMRecording{}, err
	}
	return b.GetPAMRecording(ctx, tenant, session)
}

// Whoever held a session neither reads why its recording is kept nor releases it, nobody
// releases it while a review decides, and the lead hears when it is released elsewhere.
func TestWhoeverHeldASessionDoesNotReleaseItsRecording(t *testing.T) {
	f := newFixture(t)
	a := api.New(f.st, orchestrator.NewIdempotency(f.st), orchestrator.NewOrchestrator(f.log, f.st, nil),
		api.WithInsecureHeaderResolver(), api.WithPAMCases(f.service), api.WithPAM(brokerRecordings{f: f}), api.WithEventLog(f.log))
	f.server.Close()
	f.server = httptest.NewServer(a)
	t.Cleanup(f.server.Close)
	id := f.open()
	s := f.session("hank", "one")
	f.link(lead, id, s)
	f.want(200, lead, "POST", "/"+id+"/holds", nil)
	recording := "/api/v1/access/sessions/" + s + "/recording"
	held := who{"hank", "operator"}
	other := who{"otto", "operator"}
	read := func(w who) string {
		t.Helper()
		var out api.PAMRecording
		if code := f.core(w, "GET", recording, nil, &out); code != 200 || !out.LegalHold {
			t.Fatalf("recording as %s: %d %+v", w.subject, code, out)
		}
		return out.LegalHoldReason
	}
	if reason := read(held); reason != "" {
		t.Errorf("the holder reads why their recording is held: %q", reason)
	}
	if reason := read(who{"vera", "viewer"}); reason != "" {
		t.Errorf("a viewer reads why a recording is held: %q", reason)
	}
	if reason := read(other); reason != "Preserved" || strings.Contains(reason, id) {
		t.Errorf("an operator reads %q", reason)
	}
	if code := f.core(held, "DELETE", recording+"/legal-hold", nil, nil); code != 403 {
		t.Errorf("the holder released their own recording: %d", code)
	}
	f.want(200, lead, "POST", "/"+id+"/submit", map[string]any{"finding": "f", "done": "d", "open_items": "none"})
	if code := f.core(other, "DELETE", recording+"/legal-hold", nil, nil); code != 409 {
		t.Errorf("released while a review decides: %d", code)
	}
	f.want(409, lead, "DELETE", "/"+id+"/holds", nil, "in review")
	f.want(200, lead, "POST", "/"+id+"/people", map[string]any{"subject": "audra", "role": "reviewer"})
	f.want(200, auditor, "POST", "/"+id+"/review", map[string]any{"accept": true, "holds": "keep"})
	f.want(200, lead, "GET", "/"+id, nil, `"may_release_holds":true`)
	if code := f.core(other, "DELETE", recording+"/legal-hold", nil, nil); code != 200 {
		t.Errorf("an operator releases after the review: %d", code)
	}
	f.want(200, lead, "GET", "/"+id, nil, "Somebody released this hold outside the case")
}
