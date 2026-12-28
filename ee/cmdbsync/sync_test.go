// SPDX-License-Identifier: LicenseRef-trstctl-EE

package cmdbsync

import (
	"context"
	"encoding/pem"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
)

// testSeal stands in for the tenant's key domain: it binds a value to its
// associated data and keeps it readable, which is all these tests look at.
type testSeal struct{}

func (testSeal) WithTenant(_ context.Context, tenantID string, fn func(tenantseal.Cipher) error) error {
	return fn(testCipher{tenantID})
}

type testCipher struct{ tenant string }

func (c testCipher) Seal(plaintext, aad []byte) ([]byte, error) {
	return append([]byte(c.tenant+"\x1f"+string(aad)+"\x1f"), plaintext...), nil
}

func (c testCipher) Open(sealed, aad []byte) ([]byte, error) {
	rest, ok := strings.CutPrefix(string(sealed), c.tenant+"\x1f"+string(aad)+"\x1f")
	if !ok {
		return nil, ErrNotFound
	}
	return []byte(rest), nil
}

func (c testCipher) VerifyRewrapPair([]byte, []byte, []byte) (bool, error) { return false, nil }

type world struct {
	t      *testing.T
	ctx    context.Context
	st     *store.Store
	log    *events.Log
	orch   *orchestrator.Orchestrator
	tenant string
	mode   license.Mode
	ahead  time.Duration
	s      *Service
	runner *Runner
}

func newWorld(t *testing.T) *world {
	t.Helper()
	st, log := newStore(t)
	w := &world{t: t, st: st, log: log, orch: orchestrator.NewOrchestrator(log, st, nil), tenant: uuid.NewString(), mode: license.ModeEnabled}
	w.ctx = events.ContextWithActor(context.Background(), events.Actor{Subject: "admin@example.test"})
	w.must(w.orch.RegisterTenant(w.ctx, w.tenant, "Organization", "register-organization"))
	w.restart()
	return w
}

// restart is what a new process has: nothing but the database and the events.
func (w *world) restart() {
	w.s = &Service{Store: w.st, Log: w.log, Outbox: orchestrator.NewOutbox(w.st, orchestrator.WithCircuitBreaker(0, 0)),
		Crypto: testSeal{}, Ceiling: []string{"127.0.0.1/32"}, Mode: func() license.Mode { return w.mode },
		Now: func() time.Time { return time.Now().Add(w.ahead) }}
	w.runner = &Runner{}
	w.runner.Use(w.s)
}

func (w *world) must(err error) {
	w.t.Helper()
	if err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) certificate(name string, replaces *store.Certificate) store.Certificate {
	w.t.Helper()
	issued, err := mtls.SelfSignedServerCert([]string{name}, 90*24*time.Hour)
	w.must(err)
	block, _ := pem.Decode(issued.TrustPEM)
	info, err := certinfo.Inspect(block.Bytes)
	w.must(err)
	in := store.Certificate{Subject: info.Subject, SANs: []string{name}, Issuer: info.Issuer, Serial: info.SerialNumber,
		Fingerprint: info.SHA256Fingerprint, NotBefore: &info.NotBefore, NotAfter: &info.NotAfter,
		CertificateDER: block.Bytes, Source: "issued"}
	if replaces != nil {
		out, err := w.orch.RecordSuccessorCertificate(w.ctx, w.tenant, in, replaces.ID)
		w.must(err)
		return out
	}
	out, err := w.orch.RecordCertificate(w.ctx, w.tenant, in)
	w.must(err)
	return out
}

func (w *world) settings(sn *standIn, name string) Settings {
	return Settings{Name: name, URL: sn.URL, Username: "trstctl.sync", Source: "trstctl", CAPEM: sn.CA,
		PrivateEgress: []string{"127.0.0.1/32"}, MaxWritesPerMinutes: 600}
}

// configure saves, previews and switches on one instance.
func (w *world) configure(sn *standIn, settings Settings) Instance {
	w.t.Helper()
	id := uuid.NewString()
	_, err := w.s.Save(w.ctx, w.tenant, id, SaveRequest{Settings: settings, Credential: Credential("stand-in-pass")}, true, true)
	w.must(err)
	_, err = w.s.Preview(w.ctx, w.tenant, id)
	w.must(err)
	i, err := w.s.Enable(w.ctx, w.tenant, id)
	w.must(err)
	return i
}

// run lets the worker and the outbox work until nothing is left to do.
func (w *world) run() {
	w.t.Helper()
	handler := orchestrator.HandlerFunc(func(ctx context.Context, m orchestrator.Message) error {
		_, err := w.runner.DeliverLicensed(ctx, m)
		return err
	})
	for range 8 {
		w.must(w.s.ScheduleDue(w.ctx))
		n, err := w.s.Outbox.Dispatch(w.ctx, handler)
		w.must(err)
		if n == 0 {
			return
		}
	}
}

func (w *world) instance(id string) Instance {
	w.t.Helper()
	i, err := w.s.Status(w.ctx, w.tenant, id)
	w.must(err)
	return i
}

func (w *world) items(id string) []Item {
	w.t.Helper()
	items, err := (Reader{w.st}).Items(w.ctx, w.tenant, id, "", "", 500)
	w.must(err)
	return items
}

func (w *world) notices() int {
	w.t.Helper()
	var n int
	w.must(w.st.WithTenant(w.ctx, w.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(w.ctx, `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND destination = 'notification.response'`, w.tenant).Scan(&n)
	}))
	return n
}

// only returns the single record of the stand-in.
func only(t *testing.T, sn *standIn) map[string]string {
	t.Helper()
	records := sn.all()
	if len(records) != 1 {
		t.Fatalf("records = %d, want 1: %v", len(records), records)
	}
	return records[0]
}

// Renewal, revocation, rollback and retirement reach two instances at once,
// each in its own way, and a late or repeated event writes nothing.
func TestLifecycleReachesTwoInstances(t *testing.T) {
	w := newWorld(t)
	kept, linked := startStandIn(t, "127.0.0.1:0"), startStandIn(t, "127.0.0.1:0")
	first := w.certificate("web.example.test", nil)
	a := w.configure(kept, w.settings(kept, "production"))
	link := w.settings(linked, "audit")
	link.Mode, link.RelationType = ModeLink, strings.Repeat("d", 32)
	b := w.configure(linked, link)
	if kept.written() != 0 || linked.written() != 0 {
		t.Fatal("configuring and previewing wrote to ServiceNow")
	}
	w.run()
	record := only(t, kept)
	if record["fingerprint"] != first.Fingerprint || record["state"] != "issued" || !strings.HasPrefix(record["correlation_id"], "trstctl:"+w.tenant+":") {
		t.Fatalf("first record = %v", record)
	}
	id, key := record["sys_id"], record["correlation_id"]

	// Renewal: one record updated in one instance, two linked records in the other.
	second := w.certificate("web.example.test", &first)
	w.run()
	record = only(t, kept)
	if record["sys_id"] != id || record["correlation_id"] != key || record["fingerprint"] != second.Fingerprint || record["state"] != "issued" {
		t.Fatalf("after renewal = %v", record)
	}
	two := linked.all()
	if len(two) != 2 || two[0]["state"] != "retired" || two[1]["state"] != "issued" || two[1]["fingerprint"] != second.Fingerprint {
		t.Fatalf("linked records = %v", two)
	}
	if len(linked.relations) != 1 || linked.relations[0].from != two[1]["sys_id"] || linked.relations[0].to != two[0]["sys_id"] {
		t.Fatalf("relations = %v", linked.relations)
	}

	// The same events again, and the old one after the new one.
	writes := kept.written() + linked.written()
	w.must(w.log.Replay(w.ctx, 0, func(e events.Event) error {
		if e.Type == "certificate.recorded" || e.Type == "certificate.superseded" {
			return w.orch.RecordCertificateEvent(w.ctx, e)
		}
		return nil
	}))
	w.run()
	if got := kept.written() + linked.written(); got != writes {
		t.Fatalf("repeated and late events wrote %d more times", got-writes)
	}

	// Rollback: the earlier certificate is in service again.
	_, err := w.orch.RecordConnectorDelivery(w.ctx, w.tenant, store.ConnectorDeliveryReceipt{Destination: "connector.rollback",
		Connector: "nginx", Target: "web", Fingerprint: first.Fingerprint, Status: "rolled_back"})
	w.must(err)
	w.run()
	if record = only(t, kept); record["fingerprint"] != first.Fingerprint || record["state"] != "issued" {
		t.Fatalf("after rollback = %v", record)
	}
	if two = linked.all(); two[0]["state"] != "issued" || two[1]["state"] != "retired" || len(two) != 2 {
		t.Fatalf("linked after rollback = %v", two)
	}

	// Revocation.
	w.must(w.orch.RevokeCertificate(w.ctx, w.tenant, first.Fingerprint, first.Serial, "keyCompromise", time.Now()))
	w.run()
	if record = only(t, kept); record["state"] != "revoked" {
		t.Fatalf("after revocation = %v", record)
	}

	// Retirement of the identity that the certificate was delivered for.
	owner, err := w.orch.CreateOwner(w.ctx, w.tenant, "team", "web team", "")
	w.must(err)
	identity, err := w.orch.CreateIdentity(w.ctx, w.tenant, store.Identity{Kind: "x509_certificate", Name: "web.example.test", OwnerID: owner.ID})
	w.must(err)
	_, err = w.orch.RecordConnectorDelivery(w.ctx, w.tenant, store.ConnectorDeliveryReceipt{Destination: "connector.deploy",
		IdentityID: &identity.ID, Connector: "nginx", Target: "web", Fingerprint: first.Fingerprint, Status: "delivered"})
	w.must(err)
	w.must(w.orch.Transition(w.ctx, w.tenant, identity.ID, orchestrator.StateRetired, "decommissioned"))
	w.run()
	if record = only(t, kept); record["state"] != "retired" {
		t.Fatalf("after retirement = %v", record)
	}
	for _, i := range []Instance{a, b} {
		if got := w.instance(i.ID); got.Waiting != 0 || got.LastError != "" || got.Counts[StatusSynced] == 0 || got.Counts[StatusConflict] != 0 {
			t.Fatalf("instance = %+v", got)
		}
	}
	for _, r := range linked.all() {
		if r["correlation_id"] == key && linked.URL == kept.URL {
			t.Fatal("instances share records")
		}
	}
	// Switching off stops the writing and says what stays.
	stopped, err := w.s.Disable(w.ctx, w.tenant, a.ID)
	w.must(err)
	if !strings.Contains(stopped.Stays, "stay in ServiceNow") {
		t.Fatalf("stays = %q", stopped.Stays)
	}
	writes = kept.written()
	w.certificate("other.example.test", nil)
	w.run()
	if kept.written() != writes {
		t.Fatal("a disabled instance was written")
	}
}

// A customer's field is never written; a change of a trstctl field is a
// conflict that is told and waits for a person.
func TestEditsAreNotWrittenOver(t *testing.T) {
	w := newWorld(t)
	sn := startStandIn(t, "127.0.0.1:0")
	first := w.certificate("api.example.test", nil)
	settings := w.settings(sn, "production")
	settings.Fields = DefaultFields()
	settings.Fields[0].Ownership = OwnerCustomer // name
	settings.Fields = append(settings.Fields, Field{Column: "comments", Ownership: OwnerNobody})
	i := w.configure(sn, settings)
	w.run()
	id := only(t, sn)["sys_id"]
	sn.edit(id, "name", "The customer's own name")
	sn.edit(id, "comments", "kept by hand")
	sn.edit(id, "state", "retired")
	// Without any lifecycle event, the check finds the edit.
	w.ahead += 2 * time.Hour
	w.run()
	items := w.items(i.ID)
	if len(items) != 1 || items[0].Status != StatusConflict || len(items[0].Conflicts) != 1 || items[0].Conflicts[0].Field != "state" ||
		items[0].Conflicts[0].Theirs != "retired" || items[0].Conflicts[0].Ours != "issued" {
		t.Fatalf("items = %+v", items)
	}
	if w.notices() != 1 {
		t.Fatalf("notices = %d, want 1", w.notices())
	}
	// A renewal writes the other fields and leaves all three edits.
	second := w.certificate("api.example.test", &first)
	w.ahead += 2 * time.Minute
	w.run()
	record := only(t, sn)
	if record["fingerprint"] != second.Fingerprint || record["state"] != "retired" || record["name"] != "The customer's own name" || record["comments"] != "kept by hand" {
		t.Fatalf("record = %v", record)
	}
	items = w.items(i.ID)
	if items[0].Status != StatusConflict || w.notices() != 1 {
		t.Fatalf("after renewal: %+v, notices %d", items[0], w.notices())
	}
	if _, err := w.s.Decide(w.ctx, w.tenant, i.ID, items[0].ItemID, Decision{Field: "state", Decision: DecideOverwrite, Reason: "a mistake"}); err != nil {
		t.Fatal(err)
	}
	w.run()
	if record = only(t, sn); record["state"] != "issued" || record["name"] != "The customer's own name" || w.items(i.ID)[0].Status != StatusSynced {
		t.Fatalf("after overwrite = %v %+v", record, w.items(i.ID)[0])
	}
	// Keep: the field stays theirs through the next change.
	sn.edit(id, "signature_algorithm", "their word")
	w.ahead += 2 * time.Hour
	w.run()
	item := w.items(i.ID)[0]
	if _, err := w.s.Decide(w.ctx, w.tenant, i.ID, item.ItemID, Decision{Field: "signature_algorithm", Decision: DecideKeep, Reason: "their taxonomy"}); err != nil {
		t.Fatal(err)
	}
	w.certificate("api.example.test", &second)
	w.ahead += 2 * time.Minute
	w.run()
	if record = only(t, sn); record["signature_algorithm"] != "their word" || w.items(i.ID)[0].Status != StatusSynced {
		t.Fatalf("after keep = %v %+v", record, w.items(i.ID)[0])
	}
	// A deleted record is not made again until a person says so.
	sn.set(func(s *standIn) { delete(s.records, id) })
	w.ahead += 2 * time.Hour
	w.run()
	if len(sn.all()) != 0 || w.items(i.ID)[0].Status != StatusMissing {
		t.Fatalf("after delete: %v %+v", sn.all(), w.items(i.ID)[0])
	}
	// Restored in ServiceNow, it is followed again.
	sn.set(func(s *standIn) { s.records[id] = record })
	w.ahead += 2 * time.Hour
	w.run()
	if w.items(i.ID)[0].Status != StatusSynced {
		t.Fatalf("after restore: %+v", w.items(i.ID)[0])
	}
	sn.set(func(s *standIn) { delete(s.records, id) })
	w.ahead += 2 * time.Hour
	w.run()
	if _, err := w.s.Decide(w.ctx, w.tenant, i.ID, item.ItemID, Decision{Decision: DecideRecreate, Reason: "deleted by mistake"}); err != nil {
		t.Fatal(err)
	}
	w.run()
	only(t, sn)
}

// Somebody who changes a record between trstctl's read and its write is noticed.
func TestChangeDuringAWriteIsSaid(t *testing.T) {
	w := newWorld(t)
	sn := startStandIn(t, "127.0.0.1:0")
	first := w.certificate("race.example.test", nil)
	i := w.configure(sn, w.settings(sn, "production"))
	w.run()
	id := only(t, sn)["sys_id"]
	sn.set(func(s *standIn) {
		s.afterGet = func() {
			s.records[id]["comments"] = "typed meanwhile"
			s.bump(s.records[id])
		}
	})
	w.certificate("race.example.test", &first)
	w.ahead += 2 * time.Minute
	w.run()
	if item := w.items(i.ID)[0]; !strings.Contains(item.Note, "Somebody else changed this record") || only(t, sn)["comments"] != "typed meanwhile" {
		t.Fatalf("item = %+v, record = %v", item, only(t, sn))
	}
}

// An instance that is away, limits, refuses or keeps something else: nothing is
// lost, nothing doubled, and ServiceNow's words are shown.
func TestAwayLimitedAndRefusing(t *testing.T) {
	w := newWorld(t)
	sn := startStandIn(t, "127.0.0.1:0")
	i := w.configure(sn, w.settings(sn, "production"))
	sn.set(func(s *standIn) { s.down = true })
	names := []string{"one.example.test", "two.example.test", "three.example.test"}
	for _, name := range names {
		w.certificate(name, nil)
	}
	for range 4 { // an hour away, asked now and then
		w.run()
		w.ahead += 16 * time.Minute
	}
	if got := w.instance(i.ID); got.PausedUntil == nil || !strings.Contains(got.LastError, "did not answer") || got.Waiting != 3 {
		t.Fatalf("away: %+v", got)
	}
	sn.set(func(s *standIn) { s.down, s.limited, s.retryAfter = false, 1, 600 })
	w.run()
	got := w.instance(i.ID)
	if got.PausedUntil == nil || time.Until(*got.PausedUntil)-w.ahead < 9*time.Minute || !strings.Contains(got.LastError, "Rate limit exceeded") {
		t.Fatalf("limited: %+v", got)
	}
	before := sn.requests
	w.ahead += 5 * time.Minute
	w.run()
	if sn.requests != before {
		t.Fatal("the instance was asked again before Retry-After passed")
	}
	w.ahead += 6 * time.Minute
	w.run()
	records := sn.all()
	if len(records) != 3 {
		t.Fatalf("records = %v", records)
	}
	for n, name := range names { // in the order the certificates were made
		if records[n]["subject_common_name"] != name {
			t.Fatalf("order: %d is %s", n, records[n]["subject_common_name"])
		}
	}
	if got = w.instance(i.ID); got.LastError != "" || got.Waiting != 0 || got.LastSuccessAt == nil {
		t.Fatalf("back: %+v", got)
	}

	// The right to write is gone: ServiceNow's words, and no record is lost.
	sn.set(func(s *standIn) { s.mayWrite = false })
	w.certificate("four.example.test", nil)
	w.ahead += 2 * time.Minute
	w.run()
	failed, err := (Reader{w.st}).Items(w.ctx, w.tenant, i.ID, StatusFailed, "", 10)
	w.must(err)
	if len(failed) != 1 || !strings.Contains(failed[0].Error, "ServiceNow answered 403: Operation Failed: ACL Exception") {
		t.Fatalf("refused: %+v", failed)
	}
	sn.set(func(s *standIn) { s.mayWrite, s.readOnly = true, map[string]bool{"key_size": true} })
	_, err = w.s.SyncNow(w.ctx, w.tenant, i.ID)
	w.must(err)
	w.run()
	failed, err = (Reader{w.st}).Items(w.ctx, w.tenant, i.ID, StatusFailed, "", 10)
	w.must(err)
	if len(failed) != 1 || !strings.Contains(failed[0].Error, "kept something else") || !strings.Contains(failed[0].Error, "key_size") || len(sn.all()) != 4 {
		t.Fatalf("partial: %+v", failed)
	}
}

// A lost answer, a restart in the middle and a double in ServiceNow do not
// multiply records.
func TestRestartLostAnswerAndDoubles(t *testing.T) {
	w := newWorld(t)
	sn := startStandIn(t, "127.0.0.1:0")
	first := w.certificate("db.example.test", nil)
	other := w.certificate("mail.example.test", nil)
	i := w.configure(sn, w.settings(sn, "production"))
	// The first record is made and the answer never arrives.
	sn.set(func(s *standIn) { s.loseAnswers = 1 })
	w.run()
	if len(sn.all()) != 1 || len(w.items(i.ID)) != 0 {
		t.Fatalf("lost answer: %v %v", sn.all(), w.items(i.ID))
	}
	// A new process goes on with what is left.
	w.restart()
	w.ahead += time.Hour
	w.run()
	if len(sn.all()) != 2 || len(w.items(i.ID)) != 2 {
		t.Fatalf("after restart: %v %v", sn.all(), w.items(i.ID))
	}
	for _, c := range []store.Certificate{first, other} {
		n := 0
		for _, r := range sn.all() {
			if r["fingerprint"] == c.Fingerprint {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("%s has %d records", c.Subject, n)
		}
	}
	// Records that somebody else made are adopted when there is one, and
	// reported when there are two.
	third := w.certificate("shop.example.test", nil)
	fourth := w.certificate("vpn.example.test", nil)
	adopted := sn.seed(map[string]string{"fingerprint": third.Fingerprint})
	sn.seed(map[string]string{"fingerprint": fourth.Fingerprint})
	sn.seed(map[string]string{"fingerprint": fourth.Fingerprint})
	w.ahead += 2 * time.Minute
	w.run()
	if len(sn.all()) != 5 {
		t.Fatalf("records = %d, want 5 (none added for the double)", len(sn.all()))
	}
	doubles, err := (Reader{w.st}).Items(w.ctx, w.tenant, i.ID, StatusDuplicate, "", 10)
	w.must(err)
	if len(doubles) != 1 || doubles[0].CertificateID != fourth.ID || !strings.Contains(doubles[0].Error, "several records") {
		t.Fatalf("doubles = %+v", doubles)
	}
	for _, item := range w.items(i.ID) {
		if item.CertificateID == third.ID && (item.SysID != adopted || item.Status != StatusSynced) {
			t.Fatalf("adopted = %+v", item)
		}
	}
}

// The read model is rebuilt from the events alone, and the sealed credential stays.
func TestRebuildKeepsInstancesAndRecords(t *testing.T) {
	w := newWorld(t)
	sn := startStandIn(t, "127.0.0.1:0")
	w.certificate("rebuild.example.test", nil)
	i := w.configure(sn, w.settings(sn, "production"))
	w.run()
	before, records := w.instance(i.ID), w.items(i.ID)
	projection := NewProjection(w.st)
	w.must(projection.Reset(w.ctx))
	if len(w.items(i.ID)) != 0 {
		t.Fatal("reset kept records")
	}
	w.must(w.log.Replay(w.ctx, 0, func(e events.Event) error { return projection.Apply(w.ctx, e) }))
	after := w.instance(i.ID)
	if after.State != before.State || after.Waiting != 0 || len(records) != 1 || !reflect.DeepEqual(w.items(i.ID), records) {
		t.Fatalf("after rebuild: %+v %+v", after, w.items(i.ID))
	}
	writes := sn.written()
	w.run()
	if sn.written() != writes {
		t.Fatal("a rebuild made trstctl write again")
	}
}

// Erasing a person reaches the records: the statements of the registry run on
// these tables, and a record that was replaced by the placeholder is still read
// and followed.
func TestErasureOfAPersonKeepsRecordsReadable(t *testing.T) {
	w := newWorld(t)
	sn := startStandIn(t, "127.0.0.1:0")
	w.certificate("person.example.test", nil)
	i := w.configure(sn, w.settings(sn, "production"))
	w.run()
	w.must(w.st.WithTenant(w.ctx, w.tenant, func(tx pgx.Tx) error {
		if err := w.st.CheckPrivacyPersonColumnsTx(w.ctx, tx, w.tenant); err != nil {
			return err
		}
		_, err := tx.Exec(w.ctx, `UPDATE cmdb_sync_items SET record = 'erased:000000000000' WHERE tenant_id = $1`, w.tenant)
		return err
	}))
	items := w.items(i.ID)
	if len(items) != 1 || items[0].SysID == "" || items[0].Name != "erased:000000000000" || items[0].Status != StatusSynced {
		t.Fatalf("items = %+v", items)
	}
	writes := sn.written()
	w.ahead += 2 * time.Hour
	w.run()
	only(t, sn)
	if sn.written() != writes {
		t.Fatal("an erased record was written again")
	}
}

// Without a license nothing new is written; what exists is read and ended.
func TestLapsedLicense(t *testing.T) {
	w := newWorld(t)
	sn := startStandIn(t, "127.0.0.1:0")
	first := w.certificate("lapse.example.test", nil)
	i := w.configure(sn, w.settings(sn, "production"))
	w.run()
	writes := sn.written()
	w.mode = license.ModeReadOnly
	w.certificate("lapse.example.test", &first)
	w.run()
	w.must(w.s.Pass(w.ctx, w.tenant, i.ID))
	if sn.written() != writes {
		t.Fatal("a lapsed license wrote to ServiceNow")
	}
	refused := func(err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "license is not in force now") {
			t.Fatalf("err = %v", err)
		}
	}
	_, err := w.s.Save(w.ctx, w.tenant, uuid.NewString(), SaveRequest{Settings: w.settings(sn, "second")}, true, true)
	refused(err)
	_, err = w.s.Preview(w.ctx, w.tenant, i.ID)
	refused(err)
	_, err = w.s.SyncNow(w.ctx, w.tenant, i.ID)
	refused(err)
	_, _, err = w.s.ReadyToEnable(w.ctx, w.tenant, i.ID)
	refused(err)
	if len(w.items(i.ID)) != 1 {
		t.Fatal("records cannot be read")
	}
	_, err = w.s.Disable(w.ctx, w.tenant, i.ID)
	w.must(err)
	_, err = w.s.Remove(w.ctx, w.tenant, i.ID)
	w.must(err)
}

// A changed address never receives the stored credential, and two instances
// cannot write the same class of one server.
func TestSettingsGuards(t *testing.T) {
	w := newWorld(t)
	sn, elsewhere := startStandIn(t, "127.0.0.1:0"), startStandIn(t, "127.0.0.1:0")
	id := uuid.NewString()
	_, err := w.s.Save(w.ctx, w.tenant, id, SaveRequest{Settings: w.settings(sn, "production"), Credential: Credential("stand-in-pass")}, true, true)
	w.must(err)
	_, err = w.s.Save(w.ctx, w.tenant, uuid.NewString(), SaveRequest{Settings: w.settings(sn, "again"), Credential: Credential("stand-in-pass")}, true, true)
	if err == nil || !strings.Contains(err.Error(), "overwrite each other") {
		t.Fatalf("second writer: %v", err)
	}
	moved := w.settings(elsewhere, "production")
	_, err = w.s.Save(w.ctx, w.tenant, id, SaveRequest{Settings: moved}, false, true)
	if err == nil || !strings.Contains(err.Error(), "password") {
		t.Fatalf("moved without credential: %v", err)
	}
	_, err = w.s.Enable(w.ctx, w.tenant, id)
	if err == nil || !strings.Contains(err.Error(), "Preview") {
		t.Fatalf("enable without preview: %v", err)
	}
	moved.Name = "elsewhere"
	_, err = w.s.Save(w.ctx, w.tenant, uuid.NewString(), SaveRequest{Settings: moved, Credential: Credential("x")}, true, false)
	if err == nil || !strings.Contains(err.Error(), "egress:private") {
		t.Fatalf("private egress: %v", err)
	}
	_, err = w.s.Save(w.ctx, w.tenant, id, SaveRequest{Settings: w.settings(sn, "production"), Credential: Credential("wrong")}, false, true)
	w.must(err)
	_, err = w.s.Preview(w.ctx, w.tenant, id)
	if err == nil || !strings.Contains(err.Error(), "User Not Authenticated") || strings.Contains(err.Error(), "wrong") {
		t.Fatalf("bad password: %v", err)
	}
}
