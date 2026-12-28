// SPDX-License-Identifier: LicenseRef-trstctl-EE

package policyfleet

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/notify"
)

// Stages, a site with a local rule of its own, a site that refuses, a site that
// is away, drift, an exemption and its closing.
func TestOneReleaseGoesToTheSitesStageByStage(t *testing.T) {
	w := newWorld(t)
	first := w.join("first", true)
	conflicting := w.join("conflicting", true)
	refusing := w.join("refusing", false)
	away := w.join("away", true)
	away.unreachable = true
	conflicting.local("web", "24h")

	release := w.publish("web rules", api.ChangeSet{Profiles: []api.BaselineProfile{profile("web", "720h")},
		Owners: []api.ChangeOwner{{Key: "platform", Kind: "team", Name: "Platform"}}})
	if release.ApprovedBy != "admin@center" || release.State != ReleasePublished || release.Number != 1 {
		t.Fatalf("release = %+v", release)
	}
	rollout := w.start(release, []*installation{first}, []*installation{conflicting, refusing}, []*installation{away})

	// Only the first stage is offered the release.
	if view := conflicting.check(); view.OfferAction != ActionNone {
		t.Fatalf("a site of stage 2 was offered %+v", view)
	}
	if got := w.sites(); got["conflicting"].State != siteWaiting || got["first"].State != siteNeverHeard {
		t.Fatalf("sites = %+v", got)
	}
	w.center.refused("POST", "/policy-fleet/rollouts/"+rollout.ID+"/advance", ReasonRequest{Reason: "go"}, http.StatusConflict, "first")

	view := first.check()
	if view.State != StateOffered || view.OfferNumber != 1 || view.OfferApproved != "admin@center" {
		t.Fatalf("offered = %+v", view)
	}
	preview := first.preview()
	if preview.Plan.Changes != 2 || len(preview.Conflicts) != 0 || first.validity("web") != "" {
		t.Fatalf("preview = %+v", preview)
	}
	if view = first.apply(); view.State != StateApplied || view.Follows != 1 || first.validity("web") != "720h" {
		t.Fatalf("applied = %+v, validity %q", view, first.validity("web"))
	}
	if len(view.NotRestored) != 2 || first.outboxed(ReportDestination) == 0 {
		t.Fatalf("not restored %+v, queued reports %d", view.NotRestored, first.outboxed(ReportDestination))
	}
	first.report()
	if got := w.sites()["first"]; got.State != StateApplied || got.Follows != 1 {
		t.Fatalf("first = %+v", got)
	}

	w.center.do("POST", "/policy-fleet/rollouts/"+rollout.ID+"/advance", ReasonRequest{Reason: "first is fine"}, nil)

	// The conflicting site sees the local rule, keeps it and says who answers for it.
	conflicting.check()
	preview = conflicting.preview()
	if len(preview.Conflicts) != 1 || preview.Conflicts[0].Key != "web" {
		t.Fatalf("conflicts = %+v", preview.Conflicts)
	}
	keep := Keep{Kind: "profile", Key: "web", AccountableOwner: "Dana", Reason: "payment terminals need 24h", CompensatingControl: "daily rotation"}
	conflicting.refused("POST", "/policy-fleet/centers/"+conflicting.center+"/apply",
		ApplyRequest{PlanDigest: preview.Plan.PlanDigest, Keep: []Keep{keep}}, http.StatusBadRequest, "end of the exemption")
	keep.EndsAt = w.clock.Add(48 * time.Hour)
	view = conflicting.apply(keep)
	if view.State != StateApplied || conflicting.validity("web") != "24h" {
		t.Fatalf("kept = %+v, validity %q", view, conflicting.validity("web"))
	}
	conflicting.report()

	// The refusing site says no, by file.
	view = w.carryOffer(refusing)
	if view.State != StateOffered {
		t.Fatalf("carried offer = %+v", view)
	}
	refusing.do("POST", "/policy-fleet/centers/"+refusing.center+"/refuse", ReasonRequest{Reason: "change freeze"}, &view)
	w.carryReport(refusing)
	got := w.sites()
	if got["refusing"].State != StateRefused || !strings.Contains(got["refusing"].Why, "change freeze") {
		t.Fatalf("refusing = %+v", got["refusing"])
	}
	if e := got["conflicting"].Exemptions; len(e) != 1 || e[0].AccountableOwner != "Dana" || got["conflicting"].State != StateApplied {
		t.Fatalf("conflicting = %+v", got["conflicting"])
	}
	w.center.refused("POST", "/policy-fleet/rollouts/"+rollout.ID+"/advance", ReasonRequest{Reason: "go"}, http.StatusConflict, "refusing")
	w.center.do("POST", "/policy-fleet/rollouts/"+rollout.ID+"/sites/"+refusing.siteID+"/leave-out", ReasonRequest{Reason: "frozen until January"}, nil)
	w.center.do("POST", "/policy-fleet/rollouts/"+rollout.ID+"/advance", ReasonRequest{Reason: "go"}, nil)

	// The site that is away is waited for until somebody leaves it out.
	view = away.check()
	if !strings.Contains(view.LastError, "did not answer") {
		t.Fatalf("away = %+v", view)
	}
	if got := w.sites()["away"]; got.State != siteNeverHeard || w.rollout(rollout.ID).State != RolloutRunning {
		t.Fatalf("away at the center = %+v", got)
	}
	w.center.do("POST", "/policy-fleet/rollouts/"+rollout.ID+"/sites/"+away.siteID+"/leave-out", ReasonRequest{Reason: "site is offline"}, nil)
	if r := w.rollout(rollout.ID); r.State != RolloutCompleted {
		t.Fatalf("rollout = %+v", r)
	}
	if got := w.sites(); got["away"].State != siteLeftOut || got["refusing"].State != siteLeftOut {
		t.Fatalf("left out = %+v", got)
	}

	// A local change is drift: shown, told, and taken back or excused.
	first.local("web", "48h")
	view = first.check()
	if len(view.Drift) != 1 || view.Drift[0].Key != "web" || first.outboxed(notify.DestinationResponse) != 1 {
		t.Fatalf("drift = %+v, told %d", view.Drift, first.outboxed(notify.DestinationResponse))
	}
	first.check()
	if first.outboxed(notify.DestinationResponse) != 1 {
		t.Fatal("the same drift was told twice")
	}
	first.report()
	if got := w.sites()["first"]; got.State != siteDrifted {
		t.Fatalf("first = %+v", got)
	}
	var exemption Exemption
	ask := ExemptionRequest{CenterID: first.center, Keep: Keep{Kind: "profile", Key: "web", AccountableOwner: "Sam", Reason: "a partner needs 48h",
		CompensatingControl: "weekly review", EndsAt: w.clock.Add(time.Hour)}}
	first.do("POST", "/policy-fleet/exemptions", ask, &exemption)
	if view = first.check(); len(view.Drift) != 0 {
		t.Fatalf("an excused setting is still drift: %+v", view.Drift)
	}
	first.refused("POST", "/policy-fleet/exemptions/"+exemption.ID+"/close", CloseRequest{Evidence: "done"}, http.StatusConflict, "still differs")
	// While the exemption is open the object stays out of an apply, unless the
	// person puts it back.
	w.carryOffer(first)
	web := []Ref{{Kind: "profile", Key: "web"}}
	if out := first.preview(); len(out.Exempted) != 1 || out.Plan.Changes != 0 {
		t.Fatalf("exempted = %+v", out)
	}
	var back Preview
	first.do("POST", "/policy-fleet/centers/"+first.center+"/release-preview", PreviewRequest{PutBack: web}, &back)
	if len(back.Exempted) != 0 || back.Plan.Changes != 1 {
		t.Fatalf("put back = %+v", back)
	}

	// When its time is over the difference is drift again.
	w.clock = w.clock.Add(2 * time.Hour)
	if err := first.svc.ExpireExemptions(t.Context(), first.tenant); err != nil {
		t.Fatal(err)
	}
	if view = first.check(); len(view.Drift) != 1 || first.outboxed(notify.DestinationResponse) != 3 {
		t.Fatalf("after the end: drift %+v, told %d", view.Drift, first.outboxed(notify.DestinationResponse))
	}
	// The release is put back, with a preview that says what was changed here.
	w.carryOffer(first)
	preview = first.preview()
	if len(preview.Conflicts) != 1 || !strings.Contains(preview.Conflicts[0].Why, "after release 1") {
		t.Fatalf("conflicts = %+v", preview.Conflicts)
	}
	if view = first.applyApproved(); first.validity("web") != "720h" || len(view.Drift) != 0 {
		t.Fatalf("put back = %+v", view)
	}
	var closed Exemption
	first.do("POST", "/policy-fleet/exemptions/"+exemption.ID+"/close", CloseRequest{Evidence: "change 4411"}, &closed)
	if closed.ClosedBy != "admin@first" || !strings.Contains(closed.ClosureEvidence, "Read back") {
		t.Fatalf("closed = %+v", closed)
	}
}

// A failure halts the rollout; a release is taken back site by site.
func TestAFailureHaltsAndAReleaseIsTakenBack(t *testing.T) {
	w := newWorld(t)
	good := w.join("good", true)
	bad := w.join("bad", true)
	later := w.join("later", true)
	base := w.publish("base", api.ChangeSet{Profiles: []api.BaselineProfile{profile("web", "720h")}})
	w.start(base, []*installation{good, bad, later})
	for _, site := range []*installation{good, bad, later} {
		site.check()
		site.applyApproved()
		site.report()
	}
	bad.local("web", "100h")

	// The webhook is at a private address that this installation was never
	// allowed to reach: the plan passes and the write is refused.
	second := w.publish("second", api.ChangeSet{Profiles: []api.BaselineProfile{profile("web", "480h")},
		NotificationChannels: []api.BaselineNotificationChannel{{ChannelType: "webhook", EndpointURL: "https://10.1.2.3/hook"}}})
	rollout := w.start(second, []*installation{good, bad}, []*installation{later})
	good.check()
	bad.check()
	view := bad.apply()
	if view.State != StatePartial {
		t.Fatalf("a channel that this site may not reach: %+v", view)
	}
	bad.approve()
	if bad.validity("web") != "480h" || len(view.NotRestored) != 0 {
		t.Fatalf("validity %q, not restored %+v", bad.validity("web"), view.NotRestored)
	}
	bad.report()
	r := w.rollout(rollout.ID)
	if r.State != RolloutHalted || !strings.Contains(r.Why, "bad") {
		t.Fatalf("rollout = %+v", r)
	}
	// Nothing new is applied while it is halted.
	if view := good.check(); view.OfferAction != ActionHold {
		t.Fatalf("good = %+v", view)
	}
	good.refused("POST", "/policy-fleet/centers/"+good.center+"/release-preview", PreviewRequest{}, http.StatusConflict, "paused this rollout")
	w.center.refused("POST", "/policy-fleet/rollouts/"+rollout.ID+"/advance", ReasonRequest{Reason: "go"}, http.StatusConflict, "not running")

	// Back to what each site had before.
	w.center.do("POST", "/policy-fleet/rollouts/"+rollout.ID+"/take-back", TakeBackRequest{Sites: []string{bad.siteID}, Reason: "target cannot be made"}, nil)
	view = bad.check()
	if view.OfferAction != ActionTakeBack {
		t.Fatalf("bad = %+v", view)
	}
	if view = bad.applyApproved(); view.State != StateTakenBack || view.Follows != 1 || bad.validity("web") != "100h" {
		t.Fatalf("taken back = %+v, validity %q; it had 100h before", view, bad.validity("web"))
	}
	bad.report()
	if got := w.sites()["bad"]; got.State != StateTakenBack || got.Follows != 1 {
		t.Fatalf("bad at the center = %+v", got)
	}
	w.center.refused("POST", "/policy-fleet/rollouts/"+rollout.ID+"/take-back", TakeBackRequest{Sites: []string{later.siteID}, Reason: "x"},
		http.StatusBadRequest, "were offered")

	// The center restarts, reads its history again and says the same.
	before := w.sites()
	w.center.restart()
	rebuild(t, w.center)
	if after := w.sites(); toJSON(t, after) != toJSON(t, before) {
		t.Fatalf("after a restart and a rebuild:\n%s\nbefore:\n%s", toJSON(t, after), toJSON(t, before))
	}
}

// A stop in the middle of an apply loses neither the work nor the way back.
func TestASiteThatStopsWhileApplyingFinishesAndCanStillGoBack(t *testing.T) {
	w := newWorld(t)
	site := w.join("one", true)
	site.local("web", "100h")
	release := w.publish("base", api.ChangeSet{Profiles: []api.BaselineProfile{profile("web", "720h"), profile("db", "240h")}})
	rollout := w.start(release, []*installation{site})
	site.check()
	ctx := adminContext(site)
	p, err := site.svc.planned(ctx, site.tenant, site.center, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, undo, err := site.svc.plan(ctx, site.tenant, p.changes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := site.svc.startApply(ctx, site.tenant, site.center, p.center.Offer.Sequence, "admin@one", p, undo, nil); err != nil {
		t.Fatal(err)
	}
	// One object is written and the program stops.
	site.local("db", "240h")
	site.restart()
	rebuild(t, site)
	var page Page[CenterView]
	site.do("GET", "/policy-fleet/centers", nil, &page)
	if page.Items[0].State != StateApplying {
		t.Fatalf("after the restart = %+v", page.Items[0])
	}
	if view := site.applyApproved(); view.State != StateApplied {
		t.Fatalf("finished = %+v", view)
	}
	site.report()
	w.center.do("POST", "/policy-fleet/rollouts/"+rollout.ID+"/take-back", TakeBackRequest{Reason: "wrong lifetime"}, nil)
	site.check()
	if view := site.applyApproved(); view.State != StateTakenBack || site.validity("web") != "100h" {
		t.Fatalf("taken back = %+v, web %q", view, site.validity("web"))
	}
}

func TestOffersAndReportsThatAreNotGenuineOrNewChangeNothing(t *testing.T) {
	w := newWorld(t)
	site := w.join("one", false)
	other := w.join("two", false)
	release := w.publish("base", api.ChangeSet{Profiles: []api.BaselineProfile{profile("web", "720h")}})
	rollout := w.start(release, []*installation{site, other})

	var offer Signed
	w.center.do("GET", "/policy-fleet/offers/"+site.center, nil, &offer)
	w.center.refused("GET", "/policy-fleet/offers/"+uuid.NewString(), nil, http.StatusNotFound, "no such")
	path := "/policy-fleet/centers/" + site.center + "/offer"

	forger, err := jose.GenerateRSASigningKey("forger")
	if err != nil {
		t.Fatal(err)
	}
	forged, err := seal(forger, offerFormat, Offer{EnrollmentID: site.center, Sequence: 99, IssuedAt: w.clock, Action: ActionFollow, Release: &release})
	if err != nil {
		t.Fatal(err)
	}
	site.refused("POST", path, forged, http.StatusForbidden, "signature is not from the center")
	var foreign Signed
	w.center.do("GET", "/policy-fleet/offers/"+other.center, nil, &foreign)
	site.refused("POST", path, foreign, http.StatusForbidden, "another installation")
	site.do("POST", path, offer, nil)

	// A newer offer arrives, then the old one is offered again.
	w.center.do("POST", "/policy-fleet/rollouts/"+rollout.ID+"/pause", nil, nil)
	w.carryOffer(site)
	site.refused("POST", path, offer, http.StatusConflict, "older than one")
	// A file that nobody brought for weeks is not taken either.
	w.center.do("GET", "/policy-fleet/offers/"+other.center, nil, &foreign)
	w.clock = w.clock.Add(offerLifetime + time.Hour)
	other.refused("POST", "/policy-fleet/centers/"+other.center+"/offer", foreign, http.StatusConflict, "days old")

	var report Signed
	site.do("GET", "/policy-fleet/centers/"+site.center+"/report", nil, &report)
	w.center.do("POST", "/policy-fleet/offers/"+site.center+"/report", report, nil)
	w.center.refused("POST", "/policy-fleet/offers/"+site.center+"/report", report, http.StatusConflict, "not newer")
	w.center.refused("POST", "/policy-fleet/offers/"+other.center+"/report", report, http.StatusForbidden, "signature is not from the site")
	lie, err := seal(forger, reportFormat, Report{EnrollmentID: site.center, Sequence: 1 << 62, State: StateApplied})
	if err != nil {
		t.Fatal(err)
	}
	w.center.refused("POST", "/policy-fleet/offers/"+site.center+"/report", lie, http.StatusForbidden, "signature is not from the site")

	// A site's key reaches its own offer only.
	if code, _ := w.center.send("GET", "/policy-fleet/offers/"+other.center, "site-one", syncRole, nil, nil); code != http.StatusForbidden {
		t.Fatalf("another site's offer = %d", code)
	}
	if code, _ := w.center.send("GET", "/policy-fleet/releases", "site-one", syncRole, nil, nil); code != http.StatusForbidden {
		t.Fatalf("a site key read the releases: %d", code)
	}
	if code, _ := site.send("POST", "/policy-fleet/centers/"+site.center+"/apply", "reader", "viewer", ApplyRequest{PlanDigest: "x"}, nil); code != http.StatusForbidden {
		t.Fatalf("a viewer applied: %d", code)
	}
}

// The center never offers what a site did not name, and ending works at once.
func TestASiteTakesOnlyTheKindsItNamed(t *testing.T) {
	w := newWorld(t)
	site := w.join("one", true, "owners")
	release := w.publish("base", api.ChangeSet{Profiles: []api.BaselineProfile{profile("web", "720h")}})
	w.start(release, []*installation{site})
	view := site.check()
	if view.State != StateRefused || !strings.Contains(view.Why, "does not accept profiles") || site.validity("web") != "" {
		t.Fatalf("view = %+v", view)
	}
	site.refused("POST", "/policy-fleet/centers/"+site.center+"/release-preview", PreviewRequest{}, http.StatusForbidden, "does not accept")
	site.report()
	if got := w.sites()["one"]; got.State != StateRefused {
		t.Fatalf("center sees %+v", got)
	}
	site.do("POST", "/policy-fleet/centers/"+site.center+"/kinds", KindsRequest{Kinds: []string{"profiles"}}, &view)
	if view.State != StateOffered {
		t.Fatalf("after widening = %+v", view)
	}
	site.do("DELETE", "/policy-fleet/centers/"+site.center, nil, &view)
	if view.EndedAt == nil || view.OfferAction != ActionNone {
		t.Fatalf("ended = %+v", view)
	}
	site.refused("POST", "/policy-fleet/centers/"+site.center+"/release-preview", PreviewRequest{}, http.StatusConflict, "You ended")
	site.report()
	if got := w.sites()["one"]; got.State != siteEnded {
		t.Fatalf("center sees %+v", got)
	}
}

// After the license ended, what was started is read, finished, taken back and
// ended. Nothing new starts.
func TestALapsedLicenseStartsNothingNew(t *testing.T) {
	w := newWorld(t)
	site := w.join("one", true)
	release := w.publish("base", api.ChangeSet{Profiles: []api.BaselineProfile{profile("web", "720h")}})
	rollout := w.start(release, []*installation{site})
	site.check()
	site.apply()
	site.report()
	var draft Release
	w.center.do("POST", "/policy-fleet/releases", DraftRequest{Name: "next", ChangeSet: api.ChangeSet{Name: "next", Profiles: []api.BaselineProfile{profile("web", "480h")}}}, &draft)

	w.center.mode, site.mode = license.ModeReadOnly, license.ModeReadOnly
	words := "The Enterprise license is not in force now"
	for path, body := range map[string]any{
		"/policy-fleet/releases":                            DraftRequest{Name: "more", ChangeSet: draft.ChangeSet},
		"/policy-fleet/releases/" + draft.ID + "/publish":   ReasonRequest{Reason: "x"},
		"/policy-fleet/sites":                               EnrollRequest{InstallationID: site.siteID, Center: "hq"},
		"/policy-fleet/rollouts":                            StartRequest{ReleaseID: release.ID, Stages: [][]string{{site.siteID}}},
		"/policy-fleet/rollouts/" + rollout.ID + "/advance": ReasonRequest{Reason: "x"},
		"/policy-fleet/rollouts/" + rollout.ID + "/resume":  ReasonRequest{Reason: "x"},
	} {
		w.center.refused("POST", path, body, http.StatusForbidden, words)
	}
	site.refused("POST", "/policy-fleet/exemptions", ExemptionRequest{CenterID: site.center, Keep: Keep{Kind: "profile", Key: "web"}}, http.StatusForbidden, words)
	for _, path := range []string{"/policy-fleet/releases", "/policy-fleet/sites", "/policy-fleet/rollouts"} {
		w.center.do("GET", path, nil, nil)
	}
	site.do("GET", "/policy-fleet/centers/"+site.center+"/report", nil, nil)
	// A take back still reaches the site and is applied there.
	w.center.do("POST", "/policy-fleet/rollouts/"+rollout.ID+"/take-back", TakeBackRequest{Reason: "leaving"}, nil)
	site.check()
	if view := site.apply(); view.State != StateTakenBack {
		t.Fatalf("take back = %+v", view)
	}
	site.do("DELETE", "/policy-fleet/centers/"+site.center, nil, nil)
}

func toJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// rebuild empties the read model and reads the history again.
func rebuild(t *testing.T, in *installation) {
	t.Helper()
	p := NewProjection(in.svc.Store)
	if err := p.Reset(t.Context()); err != nil {
		t.Fatal(err)
	}
	last, err := in.log.LastSequence(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := in.log.ReplayTenantTypesThrough(t.Context(), in.tenant, 1, last, AllEvents, func(e eventsEvent) error {
		return p.Apply(t.Context(), e)
	}); err != nil {
		t.Fatal(err)
	}
}

// A reader of releases who may not read owners sees none of their names, and no
// name of who answers for an exemption.
func TestOwnersAreLeftOutWithoutTheRightToReadThem(t *testing.T) {
	w := newWorld(t)
	release := w.publish("owners", api.ChangeSet{Owners: []api.ChangeOwner{{Key: "platform", Kind: "team", Name: "Platform"}}})
	in := w.center
	for _, path := range []string{"/policy-fleet/releases", "/policy-fleet/releases/" + release.ID} {
		code, out := in.send("GET", path, "reader@center", releaseReader, nil, nil)
		if code != http.StatusOK || strings.Contains(out, "Platform") {
			t.Fatalf("%s without owners:read = %d %s", path, code, out)
		}
		if _, out = in.send("GET", path, "admin@center", "admin", nil, nil); !strings.Contains(out, "Platform") {
			t.Fatalf("%s with owners:read = %s", path, out)
		}
	}
}
