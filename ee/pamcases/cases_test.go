// SPDX-License-Identifier: LicenseRef-trstctl-EE

package pamcases_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/ee/pamcases"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest/serving"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/pamholds"
	"trstctl.com/trstctl/internal/policy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// fakeRecordings stands in for the broker's recording store: the frames are
// given by the test, holds are kept by the broker's own code.
type fakeRecordings struct {
	st  *store.Store
	log *events.Log
	// before runs ahead of a change of the holds.
	before func(hold bool)
	mu     sync.Mutex
	frames map[string][]json.RawMessage
	reads  []string
}

func (f *fakeRecordings) Available() bool { return true }

func (f *fakeRecordings) Frames(_ context.Context, _, session string, from, _, _ int) ([]json.RawMessage, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if from > 0 {
		return nil, from, nil
	}
	return f.frames[session], 1, nil
}

func (f *fakeRecordings) RecordRead(_ context.Context, _, session, actor string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads = append(f.reads, actor+" "+session)
	return nil
}

func (f *fakeRecordings) change(ctx context.Context, tenant, session string, hold bool, fn func(context.Context, pamholds.Book, store.PAMRecording) error) error {
	if f.before != nil {
		f.before(hold)
	}
	return f.st.WithPAMRecordingLock(ctx, tenant, session, func(ctx context.Context) error {
		rec, err := f.st.GetPAMRecording(ctx, tenant, session)
		if err != nil {
			return err
		}
		return fn(ctx, pamholds.Book{Store: f.st, Record: func(ctx context.Context, tenant, eventType string, payload any) error {
			data, err := json.Marshal(payload)
			if err != nil {
				return err
			}
			ev, err := f.log.Append(ctx, events.Event{Type: eventType, TenantID: tenant, Data: data})
			if err != nil {
				return err
			}
			return projections.New(f.st).Apply(ctx, ev)
		}}, rec)
	})
}

// SetLegalHold places a person's hold, or releases every hold, as the recording's own address does.
func (f *fakeRecordings) SetLegalHold(ctx context.Context, tenant, session, actor string, hold bool, reason string) error {
	return f.change(ctx, tenant, session, hold, func(ctx context.Context, book pamholds.Book, rec store.PAMRecording) error {
		if hold {
			return book.Place(ctx, rec, actor, "", actor, reason)
		}
		_, err := book.Remove(ctx, rec, actor, func(store.PAMRecordingHold) bool { return true })
		return err
	})
}

func (f *fakeRecordings) HoldForCase(ctx context.Context, tenant, session, actor, caseID string) error {
	return f.change(ctx, tenant, session, true, func(ctx context.Context, book pamholds.Book, rec store.PAMRecording) error {
		return book.Place(ctx, rec, actor, caseID, "", "")
	})
}

func (f *fakeRecordings) ReleaseForCase(ctx context.Context, tenant, session, actor, caseID string) error {
	return f.change(ctx, tenant, session, false, func(ctx context.Context, book pamholds.Book, rec store.PAMRecording) error {
		_, err := book.Remove(ctx, rec, actor, func(h store.PAMRecordingHold) bool { return h.CaseID == caseID })
		return err
	})
}

// denyPaths is an attribute rule that refuses named request addresses.
type denyPaths struct {
	mu    sync.Mutex
	paths map[string]bool
}

func (d *denyPaths) EvaluateDeny(_ context.Context, in policy.ABACInput) (policy.ABACDecision, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return policy.ABACDecision{Deny: d.paths[in.Actor+" "+in.Resource["request.path"]], Reason: "not for this person"}, nil
}

type fixture struct {
	t       *testing.T
	st      *store.Store
	log     *events.Log
	tenant  string
	rec     *fakeRecordings
	deny    *denyPaths
	signer  *jose.SigningKey
	mode    license.Mode
	service *pamcases.Service
	server  *httptest.Server
	n       int
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, testDSN(t))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(st.Close)
	if err := st.WithExtraMigrations(pamcases.MigrationsFS()).Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	nats := config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true}
	log, _ := serving.NewLocalSource(t, st, nats).Open(t, projections.WithEventProjection(pamcases.NewProjection(st)))
	signer, err := jose.GenerateRSASigningKey("audit-export")
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, st: st, log: log, tenant: uuid.NewString(), signer: signer, mode: license.ModeEnabled,
		rec: &fakeRecordings{st: st, log: log, frames: map[string][]json.RawMessage{}}, deny: &denyPaths{paths: map[string]bool{}}}
	orch := orchestrator.NewOrchestrator(log, st, nil)
	if err := orch.RegisterTenant(ctx, f.tenant, "Cases", "cases-"+f.tenant); err != nil {
		t.Fatal(err)
	}
	f.start()
	return f
}

// start builds the service and the API anew, as a restart of the program does.
func (f *fixture) start() {
	f.service = &pamcases.Service{Store: f.st, Log: f.log, Signer: f.signer, Recordings: f.rec,
		Audit: audit.NewService(f.log, nil), Mode: func() license.Mode { return f.mode }}
	a := api.New(f.st, orchestrator.NewIdempotency(f.st), orchestrator.NewOrchestrator(f.log, f.st, nil), api.WithInsecureHeaderResolver(),
		api.WithPAMCases(f.service), api.WithABACDenyOverlay(f.deny, nil, nil))
	if f.server != nil {
		f.server.Close()
	}
	f.server = httptest.NewServer(a)
	f.t.Cleanup(f.server.Close)
}

type who struct{ subject, roles string }

var (
	lead     = who{"lena", "admin"}
	second   = who{"ivo", "admin"}
	auditor  = who{"audra", "auditor"}
	admin    = who{"adam", "admin"}
	outsider = who{"olga", "viewer"}
)

func (f *fixture) call(w who, method, path, key string, body any) (int, []byte) {
	f.t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			f.t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, f.server.URL+"/api/v1/access/cases"+path, reader)
	if err != nil {
		f.t.Fatal(err)
	}
	req.Header.Set("X-Tenant-ID", f.tenant)
	req.Header.Set("X-Subject", w.subject)
	req.Header.Set("X-Roles", w.roles)
	if method != http.MethodGet {
		if key == "" {
			f.n++
			key = fmt.Sprintf("key-%d", f.n)
		}
		req.Header.Set("Idempotency-Key", key)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	return res.StatusCode, raw
}

func (f *fixture) want(status int, w who, method, path string, body any, contains ...string) []byte {
	f.t.Helper()
	got, raw := f.call(w, method, path, "", body)
	if got != status {
		f.t.Fatalf("%s %s by %s: %d, want %d: %s", method, path, w.subject, got, status, raw)
	}
	for _, c := range contains {
		if !strings.Contains(string(raw), c) {
			f.t.Fatalf("%s %s by %s: no %q in %s", method, path, w.subject, c, raw)
		}
	}
	return raw
}

func lacks(t *testing.T, raw []byte, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if strings.Contains(string(raw), s) {
			t.Fatalf("answer holds %q: %s", s, raw)
		}
	}
}

// session makes a recorded session held by holder, with one command.
func (f *fixture) session(holder, command string) string {
	f.t.Helper()
	ctx := context.Background()
	id := uuid.NewString()
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	if err := f.st.WithTenant(ctx, f.tenant, func(tx pgx.Tx) error {
		if err := f.st.ApplyPAMSessionStartedTx(ctx, tx, store.PAMSession{TenantID: f.tenant, ID: id, TargetType: "ssh", TargetID: "db-" + id[:4],
			Role: "user", Status: "active", Subject: holder, RequestedBy: holder, Reason: "maintenance",
			Audit: json.RawMessage(`[]`), StartedAt: at, ExpiresAt: at.Add(time.Hour), IdempotencyKey: id}); err != nil {
			return err
		}
		if err := f.st.ApplyPAMRecordingChunkStoredTx(ctx, tx, store.PAMRecordingChunk{TenantID: f.tenant, SessionID: id, Ord: 0, Attempt: 1,
			ObjectRef: "x/" + id, SHA256: strings.Repeat("0", 64), SealedSHA256: strings.Repeat("0", 64), Size: 10, Chain: strings.Repeat("0", 64), StoredAt: at}, uuid.NewString(), true); err != nil {
			return err
		}
		return f.st.ApplyPAMRecordingSealedTx(ctx, tx, store.PAMRecording{TenantID: f.tenant, SessionID: id, SealedAt: &at,
			ManifestRef: "m/" + id, ManifestSHA256: strings.Repeat("0", 64), ManifestSignature: "sig"})
	}); err != nil {
		f.t.Fatal(err)
	}
	f.rec.frames[id] = []json.RawMessage{
		json.RawMessage(fmt.Sprintf(`{"t":1000,"e":"request","kind":"exec","v":%q}`, command)),
		json.RawMessage(fmt.Sprintf(`{"t":2000,"s":"out","d":%q}`, base64.StdEncoding.EncodeToString([]byte("printed-"+command+"\n")))),
	}
	return id
}

func (f *fixture) open(subjects ...string) string {
	f.t.Helper()
	raw := f.want(http.StatusCreated, lead, "POST", "", map[string]any{"title": "Outage of the orders database",
		"reason": "find out what happened", "investigators": []string{"ivo"}, "subjects": subjects})
	var out api.PAMCaseChanged
	if err := json.Unmarshal(raw, &out); err != nil || out.ID == "" {
		f.t.Fatalf("open: %s %v", raw, err)
	}
	return out.ID
}

func (f *fixture) link(w who, caseID, session string) {
	f.t.Helper()
	f.want(http.StatusOK, w, "POST", "/"+caseID+"/sessions", map[string]any{"session_id": session})
}

func (f *fixture) get(w who, caseID string) api.PAMCase {
	f.t.Helper()
	var c api.PAMCase
	if err := json.Unmarshal(f.want(http.StatusOK, w, "GET", "/"+caseID, nil), &c); err != nil {
		f.t.Fatal(err)
	}
	return c
}

// An investigator who loses the right to a session in the middle of a case
// reads nothing of it from then on, and the look says what was refused.
func TestLosingARightInTheMiddleOfACase(t *testing.T) {
	f := newFixture(t)
	id := f.open()
	one, two := f.session("hank", "drop-table-orders"), f.session("hank", "restart-replica")
	f.link(lead, id, one)
	f.link(second, id, two)
	f.want(200, second, "GET", "/"+id+"/timeline", nil, "drop-table-orders", "restart-replica", `"source":"recording"`, `"source":"session record"`)

	// A rule now refuses this person the first session, by its own address.
	f.deny.paths["ivo /api/v1/access/sessions/"+one] = true
	f.deny.paths["ivo /api/v1/access/sessions/"+one+"/recording/frames"] = true
	reads := len(f.rec.reads)
	raw := f.want(200, second, "GET", "/"+id+"/timeline", nil, "restart-replica", "You do not have the right to read this session now.")
	lacks(t, raw, "drop-table-orders", "db-"+one[:4])
	for _, r := range f.rec.reads[reads:] {
		if strings.HasSuffix(r, one) {
			t.Fatalf("a refused recording was read: %v", r)
		}
	}
	c := f.get(lead, id)
	found := false
	for _, l := range c.Looks {
		found = found || l.By == "ivo" && l.What == "timeline" && len(l.Refused) == 1 && l.Refused[0] == one
	}
	if !found {
		t.Fatalf("the refused look is not recorded: %+v", c.Looks)
	}
	// A rule for one of Core's own lists holds in a case too.
	f.deny.paths["lena /api/v1/access/checkouts"] = true
	f.want(200, lead, "GET", "/"+id+"/timeline", nil, "password check-outs, which you may not read now.")
	// Losing the role loses everything that needs it; an export holds nothing of it either.
	raw = f.want(200, second, "GET", "/"+id+"/export?recipient=audra", nil)
	if strings.Contains(string(raw), "drop-table") {
		t.Fatal("export of a refused session")
	}
	f.want(403, who{"ivo", "viewer"}, "GET", "/"+id+"/timeline", nil)
}

// A person the case is about sees nothing of it, whatever their rights.
func TestASubjectReadsNothingOfTheirCase(t *testing.T) {
	f := newFixture(t)
	id := f.open("sam")
	s := f.session("hank", "shred-logs")
	f.link(lead, id, s)
	for _, subject := range []who{{"sam", "admin"}, {"hank", "admin"}} {
		for _, path := range []string{"/" + id, "/" + id + "/timeline", "/" + id + "/notes", "/" + id + "/export?recipient=audra"} {
			raw := f.want(404, subject, "GET", path, nil, "There is no such case.")
			lacks(t, raw, "shred", "Outage")
		}
		lacks(t, f.want(200, subject, "GET", "", nil), id)
		f.want(404, subject, "POST", "/"+id+"/people", map[string]any{"subject": subject.subject, "role": "investigator"})
	}
	// Nobody can put the holder or the subject on the team, or export to them.
	for _, person := range []string{"hank", "sam", "SAM"} {
		f.want(409, lead, "POST", "/"+id+"/people", map[string]any{"subject": person, "role": "reviewer"})
		f.want(409, lead, "GET", "/"+id+"/export?recipient="+person, nil)
	}
	// A session that a member held cannot be linked.
	own := f.session("ivo", "own-command")
	f.want(409, lead, "POST", "/"+id+"/sessions", map[string]any{"session_id": own}, "cannot also look into it")
	// An administrator outside the team sees the team and nothing of the case.
	raw := f.want(200, admin, "GET", "/"+id, nil, `"member":false`)
	lacks(t, raw, "find out what happened", s)
	f.want(403, admin, "GET", "/"+id+"/timeline", nil)
	// Somebody without the right to recordings reaches no case at all.
	f.want(403, outsider, "GET", "/"+id, nil)
}

func TestNotesStayInTheirCircleAndExportsSayWhatIsLeftOut(t *testing.T) {
	f := newFixture(t)
	id := f.open()
	s := f.session("hank", "drop-table-orders")
	f.link(lead, id, s)
	f.want(200, lead, "POST", "/"+id+"/people", map[string]any{"subject": "audra", "role": "reviewer"})
	f.want(200, lead, "POST", "/"+id+"/people", map[string]any{"subject": "mallory", "role": "subject"})
	f.want(200, lead, "POST", "/"+id+"/notes", map[string]any{"body": "circle-of-two", "readers": []string{"ivo"}})
	f.want(200, lead, "POST", "/"+id+"/notes", map[string]any{"body": "for-the-team"})
	f.want(200, second, "GET", "/"+id+"/notes", nil, "circle-of-two", "for-the-team")
	lacks(t, f.want(200, auditor, "GET", "/"+id+"/notes", nil, "for-the-team", `"withheld":1`), "circle-of-two")
	f.want(403, admin, "GET", "/"+id+"/notes", nil)

	verify := func(w who, recipient string) (pamcases.Manifest, string) {
		t.Helper()
		var out api.PAMCaseExport
		if err := json.Unmarshal(f.want(200, w, "GET", "/"+id+"/export?recipient="+recipient, nil), &out); err != nil {
			t.Fatal(err)
		}
		jwks, err := f.signer.PublicJWKS()
		if err != nil {
			t.Fatal(err)
		}
		keys, err := jose.ParseJWKSet(jwks)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := keys.VerifyArtifact(out.Signed, jose.ArtifactPAMCaseExport)
		if err != nil {
			t.Fatal(err)
		}
		var m pamcases.Manifest
		if err := json.Unmarshal(payload, &m); err != nil {
			t.Fatal(err)
		}
		packed, err := base64.StdEncoding.DecodeString(out.Document)
		if err != nil || crypto.SHA256Hex(packed) != m.DocumentSHA256 {
			t.Fatal("document is not the signed one")
		}
		return m, unzip(t, packed)
	}
	// For a recipient outside every circle, no note.
	m, doc := verify(lead, "external-auditor")
	if strings.Contains(doc, "circle-of-two") || strings.Contains(doc, "for-the-team") || !strings.Contains(strings.Join(m.LeftOut, " "), "2 note(s)") {
		t.Fatalf("outside: %v %s", m.LeftOut, doc)
	}
	_, doc = verify(lead, "ivo")
	if !strings.Contains(doc, "circle-of-two") || !strings.Contains(doc, "for-the-team") {
		t.Fatalf("inside: %s", doc)
	}
	// The one who exports cannot take a note out that they may not read.
	_, doc = verify(auditor, "ivo")
	if strings.Contains(doc, "circle-of-two") {
		t.Fatalf("auditor exported a note outside their circle: %s", doc)
	}

	// The audit view says that a note was added and keeps its text and circle out.
	records, err := audit.NewService(f.log, nil).Search(context.Background(), audit.Query{TenantID: f.tenant})
	if err != nil {
		t.Fatal(err)
	}
	all, err := json.Marshal(records)
	if err != nil {
		t.Fatal(err)
	}
	lacks(t, all, "circle-of-two", "for-the-team", "find out what happened", "Outage of the orders")
	// Neither does a search by a word or a person that the view keeps back: the hit alone would
	// tell a subject with the audit right that a case names them.
	for name, query := range map[string]audit.Query{"word": {Contains: "circle-of-two"}, "person": {Contains: "mallory"},
		"persons": {ContainsAny: []string{"mallory"}}, "about": {About: audit.NewAbout("mallory", "mallory", "", []string{"mallory"}, nil)}} {
		query.TenantID = f.tenant
		found, err := audit.NewService(f.log, nil).Search(context.Background(), query)
		if err != nil {
			t.Fatal(err)
		}
		for _, record := range found {
			if strings.HasPrefix(record.Type, "pam.case.") {
				t.Errorf("the audit search by %s finds %s", name, record.Type)
			}
		}
	}
	if !strings.Contains(string(all), pamcases.EventNoteAdded) || !strings.Contains(string(all), `"body":"withheld"`) {
		t.Fatalf("audit: %s", all)
	}
}

func unzip(t *testing.T, packed []byte) string {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestHoldsReviewAndTheEndOfACase(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	id, other := f.open(), f.open()
	mine, theirs, gone := f.session("hank", "one"), f.session("hank", "two"), f.session("hank", "three")
	for _, s := range []string{mine, theirs, gone} {
		f.link(lead, id, s)
	}
	f.link(lead, other, mine)
	// A person held one recording outside any case; retention removed another.
	if err := f.rec.SetLegalHold(ctx, f.tenant, theirs, "olga", true, "subpoena"); err != nil {
		t.Fatal(err)
	}
	if err := f.st.WithTenant(ctx, f.tenant, func(tx pgx.Tx) error {
		return f.st.ApplyPAMRecordingDeletedTx(ctx, tx, f.tenant, gone, time.Now().UTC())
	}); err != nil {
		t.Fatal(err)
	}
	raw := f.want(200, lead, "POST", "/"+id+"/holds", nil, "Held by this case.", "Held by a person", "retention period removed")
	lacks(t, raw, "subpoena")
	f.want(200, lead, "GET", "/"+id+"/timeline", nil, "retention period removed the recording")
	f.want(200, lead, "POST", "/"+other+"/holds", nil, "Held by another case.")
	f.want(409, lead, "DELETE", "/"+id+"/sessions/"+mine, nil, "Release the hold first")
	held := func(session string) bool {
		rec, err := f.st.GetPAMRecording(ctx, f.tenant, session)
		if err != nil {
			t.Fatal(err)
		}
		return rec.LegalHold
	}

	f.want(200, lead, "POST", "/"+id+"/people", map[string]any{"subject": "audra", "role": "reviewer"})
	// Only a submitted case is reviewed, and the lead sends it.
	f.want(409, auditor, "POST", "/"+id+"/review", map[string]any{"accept": true}, "not waiting")
	finding := map[string]any{"finding": "a script dropped the table", "done": "restored", "open_items": "nothing"}
	f.want(403, second, "POST", "/"+id+"/submit", finding, "The lead")
	f.want(400, lead, "POST", "/"+id+"/submit", map[string]any{"finding": "x", "done": "y"}, "what stays open")
	f.want(200, lead, "POST", "/"+id+"/submit", finding)
	f.want(409, lead, "POST", "/"+id+"/lines", map[string]any{"happened_at": time.Now().Add(-time.Hour), "text": "late"}, "in review")
	// Who investigated cannot review, and neither can a team member without the role.
	for _, w := range []who{lead, second} {
		f.want(403, w, "POST", "/"+id+"/review", map[string]any{"accept": true, "holds": "keep"}, "did not investigate")
	}
	f.want(403, lead, "POST", "/"+id+"/review", map[string]any{"accept": true, "holds": "keep", "single_operator": true}, "single-operator")
	// Closing does not let go of a hold in silence.
	f.want(409, auditor, "POST", "/"+id+"/review", map[string]any{"accept": true}, "keep")
	if !held(mine) {
		t.Fatal("hold ended")
	}
	f.want(200, auditor, "POST", "/"+id+"/review", map[string]any{"accept": true, "holds": "release"})
	// The other case still claims the recording, so it stays held; the person's hold stays too.
	if !held(mine) || !held(theirs) {
		t.Fatalf("held mine=%v theirs=%v", held(mine), held(theirs))
	}
	c := f.get(lead, id)
	if c.State != "closed" || c.Finding == "" || c.OpenItems != "nothing" || c.ReviewedBy != "audra" {
		t.Fatalf("closed case: %+v", c)
	}
	// The last claim ends the hold.
	f.want(200, lead, "DELETE", "/"+other+"/holds", nil)
	if held(mine) || !held(theirs) {
		t.Fatalf("after release: mine=%v theirs=%v", held(mine), held(theirs))
	}

	// A closed case takes nothing, and opens again only with a reason.
	f.want(409, lead, "POST", "/"+id+"/sessions", map[string]any{"session_id": f.session("hank", "four")}, "closed")
	f.want(409, lead, "POST", "/"+id+"/notes", map[string]any{"body": "after"}, "closed")
	f.want(400, lead, "POST", "/"+id+"/reopen", map[string]any{"reason": " "})
	f.want(403, auditor, "POST", "/"+id+"/reopen", map[string]any{"reason": "new log"})
	f.want(200, lead, "POST", "/"+id+"/reopen", map[string]any{"reason": "new log"})
	if got := f.get(lead, id); got.State != "open" || got.ReopenReason != "new log" {
		t.Fatalf("reopened: %+v", got)
	}
}

func TestSingleOperatorReviewsTheirOwnCase(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	raw := f.want(201, lead, "POST", "", map[string]any{"title": "alone", "reason": "one operator"})
	var out api.PAMCaseChanged
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	f.want(200, lead, "POST", "/"+out.ID+"/submit", map[string]any{"finding": "a", "done": "b", "open_items": "none"})
	body := map[string]any{"accept": true, "single_operator": true}
	f.want(403, lead, "POST", "/"+out.ID+"/review", body, "single-operator")
	orch := orchestrator.NewOrchestrator(f.log, f.st, nil)
	if _, err := orch.SetSingleOperator(ctx, f.tenant, true, lead.subject); err != nil {
		t.Fatal(err)
	}
	f.service.Regulated = true
	f.want(403, lead, "POST", "/"+out.ID+"/review", body, "regulated")
	f.service.Regulated = false
	f.want(200, lead, "POST", "/"+out.ID+"/review", body)
	if c := f.get(lead, out.ID); c.State != "closed" || !c.ReviewedAlone {
		t.Fatalf("%+v", c)
	}
}

// Two people write at the same moment; both lines stay, one of two decisions on
// the same revision wins, and the same request sent again changes nothing.
func TestWritesAtTheSameMomentAndAgain(t *testing.T) {
	f := newFixture(t)
	id := f.open()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := lead
			if i%2 == 1 {
				w = second
			}
			status, raw := f.call(w, "POST", "/"+id+"/lines", fmt.Sprintf("parallel-%d", i),
				map[string]any{"happened_at": time.Now().Add(-time.Minute), "text": fmt.Sprintf("line-%d", i)})
			if status != 200 {
				t.Errorf("line %d: %d %s", i, status, raw)
			}
		}()
	}
	wg.Wait()
	c := f.get(lead, id)
	if c.Revision != 9 {
		t.Fatalf("revision %d, want 9", c.Revision)
	}
	line := map[string]any{"happened_at": time.Now().Add(-time.Minute).UTC(), "text": "once"}
	for range 2 {
		if status, raw := f.call(lead, "POST", "/"+id+"/lines", "same-key", line); status != 200 {
			t.Fatalf("%d %s", status, raw)
		}
	}
	// The stored answer is gone, as after a stop before it was saved: the change is still made once.
	if _, err := f.st.SystemPool().Exec(context.Background(), `DELETE FROM idempotency_keys`); err != nil {
		t.Fatal(err)
	}
	if status, raw := f.call(lead, "POST", "/"+id+"/lines", "same-key", line); status != 200 {
		t.Fatalf("%d %s", status, raw)
	}
	if raw := f.want(200, lead, "GET", "/"+id+"/timeline", nil); strings.Count(string(raw), `"once"`) != 1 {
		t.Fatalf("line made more than once: %s", raw)
	}
	stale := f.get(lead, id).Revision
	f.want(200, second, "POST", "/"+id+"/lines", line)
	f.want(409, lead, "POST", "/"+id+"/submit", map[string]any{"finding": "a", "done": "b", "open_items": "c", "revision": stale}, "Read it again")
}

// A restart keeps everything, a rebuild from the events gives the same case,
// and a lapsed license reads, finishes and exports but starts nothing.
func TestRestartRebuildAndLapsedLicense(t *testing.T) {
	f := newFixture(t)
	id := f.open()
	s := f.session("hank", "drop-table-orders")
	f.link(lead, id, s)
	f.want(200, lead, "POST", "/"+id+"/notes", map[string]any{"body": "note-kept", "readers": []string{"ivo"}})
	f.want(200, lead, "POST", "/"+id+"/holds", nil)
	f.mode = license.ModeReadOnly
	const ended = "license is not in force now"
	f.want(403, lead, "POST", "", map[string]any{"title": "new", "reason": "r"}, ended)
	f.want(403, lead, "POST", "/"+id+"/sessions", map[string]any{"session_id": s}, ended)
	f.want(403, lead, "POST", "/"+id+"/holds", nil, ended)
	f.want(403, lead, "POST", "/"+id+"/evidence", map[string]any{"installation_id": uuid.NewString(), "manifest_signature": "x", "frames": []any{}}, ended)
	f.want(403, lead, "POST", "/"+id+"/people", map[string]any{"subject": "new-person", "role": "investigator"}, ended)
	f.want(200, lead, "GET", "/"+id+"/timeline", nil, "drop-table-orders")
	f.want(200, lead, "GET", "/"+id+"/export?recipient=ivo", nil, "signed")
	f.want(200, lead, "POST", "/"+id+"/people", map[string]any{"subject": "audra", "role": "reviewer"})
	f.want(200, lead, "POST", "/"+id+"/submit", map[string]any{"finding": "a", "done": "b", "open_items": "c"})
	f.want(200, auditor, "POST", "/"+id+"/review", map[string]any{"accept": true, "holds": "release"})
	f.want(403, lead, "POST", "/"+id+"/reopen", map[string]any{"reason": "again"}, ended)

	before := f.get(second, id)
	f.start()
	ctx := context.Background()
	if err := projections.New(f.st, projections.WithEventProjection(pamcases.NewProjection(f.st))).Rebuild(ctx, f.log); err != nil {
		t.Fatal(err)
	}
	after := f.get(second, id)
	if after.Revision != before.Revision || after.Lead != "lena" || len(after.Holds) != 1 || after.State != "closed" || len(after.People) != len(before.People) {
		t.Fatalf("rebuild: before %+v after %+v", before, after)
	}
	f.want(200, second, "GET", "/"+id+"/notes", nil, "note-kept")

}

// Without the service every way in answers with one sentence.
func TestWithoutALicenseEveryRouteRefuses(t *testing.T) {
	a := api.New(nil, nil, nil, api.WithInsecureHeaderResolver())
	id := uuid.NewString()
	n := 0
	for _, r := range []struct{ method, path string }{
		{"GET", ""}, {"POST", ""}, {"GET", "/" + id}, {"POST", "/" + id + "/people"}, {"POST", "/" + id + "/sessions"},
		{"DELETE", "/" + id + "/sessions/" + id}, {"POST", "/" + id + "/evidence"}, {"GET", "/" + id + "/timeline"},
		{"POST", "/" + id + "/lines"}, {"GET", "/" + id + "/notes"}, {"POST", "/" + id + "/notes"}, {"POST", "/" + id + "/holds"},
		{"DELETE", "/" + id + "/holds"}, {"POST", "/" + id + "/submit"}, {"POST", "/" + id + "/review"}, {"POST", "/" + id + "/reopen"},
		{"GET", "/" + id + "/export"},
	} {
		req := httptest.NewRequest(r.method, "/api/v1/access/cases"+r.path, strings.NewReader(`{}`))
		req.Header.Set("X-Tenant-ID", uuid.NewString())
		req.Header.Set("X-Roles", "admin")
		req.Header.Set("X-Subject", "a")
		n++
		req.Header.Set("Idempotency-Key", fmt.Sprint(n))
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), api.PAMCasesUnlicensed) {
			t.Errorf("%s %s: %d %s", r.method, r.path, rec.Code, rec.Body.String())
		}
	}
}
