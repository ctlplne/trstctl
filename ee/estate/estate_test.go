// SPDX-License-Identifier: LicenseRef-trstctl-EE

package estate

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/projections"
)

var scale = flag.Int("estate.scale", 2000, "entries of one installation in the size test")

const center = "00000000-0000-0000-0000-0000000000ce"

var everyPart = []string{DataInventory, DataCertificates, DataHostKeys, DataSoftware, DataOwners, DataLocations}

// member is one installation: its own tenant, signing key and inventory.
type member struct {
	tenant  string
	service *Service
	key     *jose.SigningKey
	share   Share
	doc     cbom.CycloneDXBOM
	id      string
	// lost is the permission that the person who agreed no longer holds.
	lost authz.Permission
}

type world struct {
	t       *testing.T
	center  *Service
	mode    license.Mode
	clock   time.Time
	members map[string]*member
}

func (w *world) fingerprint(key *jose.SigningKey) string {
	jwks, err := key.PublicJWKS()
	if err != nil {
		w.t.Fatal(err)
	}
	return Fingerprint(jwks)
}

func newWorld(t *testing.T) *world {
	st, log := newStore(t)
	w := &world{t: t, mode: license.ModeEnabled, clock: time.Now().UTC().Truncate(time.Second), members: map[string]*member{}}
	key, err := jose.GenerateRSASigningKey("center")
	if err != nil {
		t.Fatal(err)
	}
	w.center = &Service{Store: st, Log: log, Signer: key, Mode: func() license.Mode { return w.mode }, Now: func() time.Time { return w.clock }}
	return w
}

// join makes an installation that agrees to share parts and registers it at the center.
func (w *world) join(name, unit string, parts []string) *member {
	t := w.t
	t.Helper()
	ctx := t.Context()
	key, err := jose.GenerateRSASigningKey(name)
	if err != nil {
		t.Fatal(err)
	}
	m := &member{tenant: uuid.NewString(), key: key}
	m.service = &Service{Store: w.center.Store, Log: w.center.Log, Signer: key, Mode: w.center.Mode, Now: w.center.Now}
	m.share, err = m.service.Allow(ctx, m.tenant, uuid.NewString(), ShareRequest{Center: "hq", Reader: "hq", Data: parts,
		ExpiresAt: w.clock.AddDate(1, 0, 0)}, func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	registered, err := w.center.Register(ctx, center, uuid.NewString(), RegisterRequest{Name: name, BusinessUnit: unit, Card: *m.share.Card, Fingerprint: m.share.Card.Fingerprint}, false)
	if err != nil {
		t.Fatal(err)
	}
	m.id = registered.ID
	w.members[name] = m
	return m
}

// rights is what the person who agreed still holds.
func (m *member) rights(context.Context, string) (func(authz.Permission) bool, error) {
	return func(p authz.Permission) bool { return p != m.lost }, nil
}

func (m *member) pages(_ context.Context, _ string, _ api.CBOMContent, emit func([]cbom.CycloneDXAssetJS) error) error {
	return emit(m.doc.Components)
}

func (m *member) fetch(ctx context.Context) (Bundle, error) {
	return m.service.ExportShare(ctx, m.tenant, m.share.ID, Caller{Subject: "hq"}, m.rights, m.pages)
}

func (w *world) export(m *member) Bundle {
	t := w.t
	t.Helper()
	w.clock = w.clock.Add(time.Minute)
	m.share.Reader = "hq"
	b, err := m.fetch(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// forged is an export signed by key under the given header.
func forged(t *testing.T, key *jose.SigningKey, header bundleHeader) Bundle {
	t.Helper()
	p, err := newPacker(header.Data)
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := p.seal(key, header)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (w *world) deliver(m *member) Imported {
	t := w.t
	t.Helper()
	out, err := w.center.Import(t.Context(), center, m.id, w.export(m))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// One certificate has one end, wherever it is seen.
var sharedEnd = time.Now().AddDate(1, 0, 0)

func inventory(owner, status string, extra ...cbom.CycloneDXAsset) cbom.CycloneDXBOM {
	shared := cbom.CycloneDXCertificate{Fingerprint: strings.Repeat("a", 64), Subject: "CN=shared.example", Issuer: "CN=Corp CA",
		NotAfter: sharedEnd, KeyRefs: []string{"k1"}, Locations: []string{"10.0.0.1:443"},
		Facts: cbom.AssetFacts{Owner: owner, Application: "billing", Status: status, Evidence: cbom.EvidenceObserved, LastObserved: time.Now()}}
	assets := append([]cbom.CycloneDXAsset{{ID: "k1", Kind: "certificate-key", Location: "10.0.0.1:443", Algorithm: "RSA", KeyBits: 2048,
		CertificateFingerprint: shared.Fingerprint, Strength: "acceptable", QuantumVulnerable: true, MigrationTarget: "ML-DSA-65"}}, extra...)
	return cbom.CycloneDXWith(assets, cbom.CycloneDXSupplement{Certificates: []cbom.CycloneDXCertificate{shared}},
		cbom.CycloneDXMeta{SerialUUID: uuid.NewString(), GeneratedAt: time.Now(), ToolVersion: "test"})
}

func (w *world) picture(v Viewer, view string) Picture {
	w.t.Helper()
	p, err := w.center.Picture(w.t.Context(), center, v, view, false)
	if err != nil {
		w.t.Fatal(err)
	}
	return p
}

var all = Viewer{All: true, Owners: true}

func groups(p Picture) string {
	var out []string
	for _, g := range p.Groups {
		out = append(out, fmt.Sprintf("%s=%d", g.Value, g.Items))
	}
	slices.Sort(out)
	return strings.Join(out, ",")
}

// Three installations with different data: one certificate in two of them with
// two owners, one installation that shares little, and a reader of one unit.
func TestEstateConsolidatesAndKeepsSources(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	de, us := w.join("germany", "emea", everyPart), w.join("usa", "americas", everyPart)
	lab := w.join("lab", "secret-unit", []string{DataInventory})
	de.doc = inventory("team-de", "active", cbom.CycloneDXAsset{ID: "weak", Kind: "host-config", Location: "/etc/nginx.conf", Protocol: "TLSv1.0",
		Strength: "weak", OutOfPolicy: true, QuantumVulnerable: true})
	us.doc = inventory("team-us", "active")
	lab.doc = inventory("team-lab", "active", cbom.CycloneDXAsset{ID: "lab-only", Kind: "certificate-key", Location: "lab:1", Algorithm: "Ed25519",
		KeyBits: 256, CertificateFingerprint: strings.Repeat("b", 64), Strength: "strong"})
	for _, m := range []*member{de, us, lab} {
		w.deliver(m)
	}

	p := w.picture(all, "")
	// The lab did not agree to certificates: its certificate keys are uses of an algorithm,
	// without the fingerprint that would join them to another installation's certificate.
	if p.Total.Certificates != 1 || p.Total.Items != 4 || p.Total.AtRisk != 1 || p.Total.Conflicts != 1 {
		t.Fatalf("total = %+v %s", p.Total, groups(p))
	}
	if got := groups(w.picture(all, "owner")); got != "conflicting=1,unknown=3" {
		t.Fatalf("owners = %s", got)
	}
	if got := groups(w.picture(all, "business_unit")); got != "americas=1,emea=2,secret-unit=2" {
		t.Fatalf("units = %s", got)
	}
	if !strings.Contains(strings.Join(p.NotCovered, "\n"), "lab: The installation does not share owners") {
		t.Fatalf("not covered = %v", p.NotCovered)
	}

	// A reader of one unit learns nothing about the others, not even their number.
	emea := Viewer{Units: []string{"emea"}, Owners: true}
	p = w.picture(emea, "")
	raw, _ := json.Marshal(p)
	if p.Total.Items != 2 || p.Total.Conflicts != 0 || strings.Contains(string(raw), "secret-unit") || strings.Contains(string(raw), "usa") {
		t.Fatalf("emea sees %s", raw)
	}
	items, err := w.center.Items(ctx, center, emea, ItemFilter{Limit: 1})
	if err != nil || len(items.Items) != 1 || items.NextCursor == "" || !items.Items[0].AtRisk {
		t.Fatalf("first item = %+v %v", items, err)
	}
	items, err = w.center.Items(ctx, center, emea, ItemFilter{Limit: 5, Cursor: items.NextCursor})
	if err != nil || len(items.Items) != 1 || items.Items[0].Owner != "team-de" || len(items.Items[0].Places) != 1 || items.NextCursor != "" {
		t.Fatalf("second page = %+v %v", items, err)
	}
	if nobody := w.picture(Viewer{Owners: true}, ""); nobody.Total.Items != 0 || len(nobody.Installations) != 0 {
		t.Fatalf("a reader with no unit sees %+v", nobody)
	}
	if _, err := w.center.Picture(ctx, center, Viewer{All: true}, "owner", false); err == nil {
		t.Fatal("owners shown without owners:read")
	}
	export, err := w.center.Export(ctx, center, Viewer{All: true}, "csv")
	if err != nil || strings.Contains(export.CSV, "team-") || !strings.Contains(export.CSV, "germany") {
		t.Fatalf("export without owners:read: %v\n%s", err, export.CSV)
	}

	conflicts, err := w.center.Conflicts(ctx, center, all, 10, "")
	if err != nil || len(conflicts.Items) != 1 || conflicts.Items[0].Attribute != "owner" || !conflicts.Items[0].Open || len(conflicts.Items[0].Values) != 2 {
		t.Fatalf("conflicts = %+v %v", conflicts, err)
	}
	c := conflicts.Items[0]
	if _, err := w.center.Decide(ctx, center, all, c.Identity, "owner", "team-lab", "because"); err == nil {
		t.Fatal("decided a value no installation reports")
	}
	decided, err := w.center.Decide(ctx, center, all, c.Identity, "owner", "team-de", "Germany runs the service")
	if err != nil || decided.Open || decided.Decision == nil {
		t.Fatalf("decide = %+v %v", decided, err)
	}
	if got := groups(w.picture(all, "owner")); got != "team-de=1,unknown=3" {
		t.Fatalf("owners after the decision = %s", got)
	}
	var said int
	if err := w.center.Store.SystemPool().QueryRow(ctx, `SELECT count(DISTINCT owner) FROM estate_facts WHERE identity = $1 AND owner <> ''`, c.Identity).Scan(&said); err != nil || said != 2 {
		t.Fatalf("the decision changed an installation's data: %d %v", said, err)
	}
	// A new third answer opens the question again.
	us.doc = inventory("team-new", "revoked")
	w.deliver(us)
	conflicts, _ = w.center.Conflicts(ctx, center, all, 10, "")
	if len(conflicts.Items) != 2 || !conflicts.Items[0].Open || !conflicts.Items[1].Open {
		t.Fatalf("conflicts after new data = %+v", conflicts)
	}

	points, err := w.center.Progress(ctx, center, emea)
	if err != nil || len(points) != 1 || points[0].Items != 2 {
		t.Fatalf("progress = %+v %v", points, err)
	}
	cdx, err := w.center.Export(ctx, center, all, "cyclonedx")
	if err != nil || !strings.Contains(string(cdx.CycloneDX), "installation=germany") || !strings.Contains(string(cdx.CycloneDX), "team-new") {
		t.Fatalf("cyclonedx = %v %s", err, cdx.CycloneDX)
	}

	// A rebuild from the events gives the same picture.
	before, _ := json.Marshal(w.picture(all, "owner"))
	if err := projections.New(w.center.Store, projections.WithEventProjection(NewProjection(w.center.Store))).Rebuild(ctx, w.center.Log); err != nil {
		t.Fatal(err)
	}
	if after, _ := json.Marshal(w.picture(all, "owner")); string(after) != string(before) {
		t.Fatalf("rebuild changed the picture:\n%s\n%s", before, after)
	}

	// Removal takes everything the installation sent.
	if _, err := w.center.Remove(ctx, center, us.id); err != nil {
		t.Fatal(err)
	}
	if p := w.picture(all, ""); p.Total.Conflicts != 0 || len(p.Installations) != 2 {
		t.Fatalf("after removal = %+v", p.Total)
	}
}

func TestEstateRefusesWhatItCannotTrust(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	de, us := w.join("germany", "emea", everyPart), w.join("usa", "americas", everyPart)
	de.doc, us.doc = inventory("a", "active"), inventory("a", "active")
	first := w.export(de)
	w.clock = w.clock.Add(time.Minute)
	refused := func(id string, b Bundle, words string) {
		t.Helper()
		if _, err := w.center.Import(ctx, center, id, b); err == nil || !strings.Contains(err.Error(), words) {
			t.Fatalf("import = %v, want %q", err, words)
		}
	}
	changed := first
	packed, _ := base64.StdEncoding.DecodeString(first.Body)
	packed[len(packed)/2] ^= 1
	changed.Body = base64.StdEncoding.EncodeToString(packed)
	refused(de.id, changed, "changed after it was signed")

	stranger, _ := jose.GenerateRSASigningKey("stranger")
	refused(de.id, forged(t, stranger, bundleHeader{ShareID: de.share.ID, Center: "hq", TakenAt: w.clock}), "names the signing key "+w.fingerprint(stranger)+", but the key registered for germany is "+de.share.Card.Fingerprint)
	// A real export of another installation does not fit this registration.
	refused(de.id, w.export(us), "the key registered for germany is")
	// The same key, another agreement: a compromised installation cannot speak for another one.
	refused(de.id, forged(t, de.key, bundleHeader{ShareID: us.share.ID, Center: "hq", TakenAt: w.clock}), "another agreement")
	refused(de.id, forged(t, de.key, bundleHeader{ShareID: de.share.ID, Center: "hq", TakenAt: w.clock.Add(48 * time.Hour)}), "in the future")

	second := w.deliver(de)
	if second.Added != 1 {
		t.Fatalf("import = %+v", second)
	}
	refused(de.id, first, "not newer")
	// The same export again is harmless and changes nothing.
	latest := w.export(de)
	if _, err := w.center.Import(ctx, center, de.id, latest); err != nil {
		t.Fatal(err)
	}
	if again, err := w.center.Import(ctx, center, de.id, latest); err != nil || !again.Unchanged {
		t.Fatalf("again = %+v %v", again, err)
	}
	// Removing and registering again does not let an old file back in.
	if _, err := w.center.Remove(ctx, center, de.id); err != nil {
		t.Fatal(err)
	}
	back, err := w.center.Register(ctx, center, uuid.NewString(), RegisterRequest{Name: "germany", BusinessUnit: "emea", Card: *de.share.Card, Fingerprint: de.share.Card.Fingerprint}, false)
	if err != nil {
		t.Fatal(err)
	}
	refused(back.ID, first, "not newer")

	// The installation ends the agreement; nothing more goes out.
	if _, err := de.service.End(ctx, de.tenant, de.share.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := de.fetch(ctx); err == nil || !strings.Contains(err.Error(), "ended") {
		t.Fatalf("export after the end = %v", err)
	}

	// After the license lapses: read, export, end and remove work; nothing new starts.
	usExport := w.export(us)
	w.mode = license.ModeReadOnly
	refused(us.id, usExport, "license is not in force now")
	if _, err := w.center.Register(ctx, center, uuid.NewString(), RegisterRequest{}, false); err == nil {
		t.Fatal("registered without a license")
	}
	w.picture(all, "")
	if _, err := w.center.Evidence(ctx, center, all, "admin"); err != nil {
		t.Fatal(err)
	}
	w.export(us)
	if _, err := w.center.SetViewer(ctx, center, ViewerGrant{Subject: "r"}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.center.Remove(ctx, center, us.id); err != nil {
		t.Fatal(err)
	}
}

// A stop in the middle of an import shows nothing of it, and reading the same
// export again finishes it.
func TestEstateImportStoppedInTheMiddle(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	m := w.join("germany", "emea", everyPart)
	m.doc = inventory("a", "active")
	w.deliver(m)
	before, _ := json.Marshal(w.picture(all, ""))
	// An import computed against other data than the center holds applies nothing.
	held, err := (Register{w.center.Store}).Installation(ctx, center, m.id)
	if err != nil {
		t.Fatal(err)
	}
	late := ImportStarted{InstallationID: m.id, ImportID: uuid.NewString(), Base: "older"}
	for _, step := range []struct {
		kind    string
		payload any
	}{{EventImportStarted, late}, {EventImportCompleted, ImportCompleted{InstallationID: m.id, ImportID: late.ImportID, TakenAt: w.clock.Add(time.Hour)}}} {
		if err := w.center.record(ctx, center, step.kind, step.payload); err != nil {
			t.Fatal(err)
		}
	}
	if after, err := (Register{w.center.Store}).Installation(ctx, center, m.id); err != nil || !after.TakenAt.Equal(*held.TakenAt) {
		t.Fatalf("a late import applied: %+v %v", after, err)
	}
	stopped := ImportStarted{InstallationID: m.id, ImportID: uuid.NewString(), Base: held.Digest}
	if err := w.center.record(ctx, center, EventImportStarted, stopped); err != nil {
		t.Fatal(err)
	}
	if err := w.center.record(ctx, center, EventImportChunk, ImportChunk{InstallationID: m.id, ImportID: stopped.ImportID,
		Facts: []Fact{{Key: "certificate:half", Identity: "certificate:half", Class: "certificate", Locations: []string{}}}}); err != nil {
		t.Fatal(err)
	}
	if after, _ := json.Marshal(w.picture(all, "")); string(after) != string(before) {
		t.Fatalf("half an import is visible:\n%s\n%s", before, after)
	}
	w.center = &Service{Store: w.center.Store, Log: w.center.Log, Signer: w.center.Signer, Mode: w.center.Mode, Now: w.center.Now}
	m.doc = inventory("a", "active", cbom.CycloneDXAsset{ID: "new", Kind: "certificate-key", Location: "n", Algorithm: "RSA", KeyBits: 1024,
		CertificateFingerprint: strings.Repeat("c", 64), Strength: "weak"})
	if got := w.deliver(m); got.Added != 1 || got.Removed != 0 {
		t.Fatalf("after the restart = %+v", got)
	}
	if p := w.picture(all, ""); p.Total.Items != 2 {
		t.Fatalf("total = %+v", p.Total)
	}
}

func TestEstateSize(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	m := w.join("germany", "emea", everyPart)
	n := *scale
	assets := make([]cbom.CycloneDXAsset, n)
	certificates := make([]cbom.CycloneDXCertificate, n)
	for i := range n {
		fp := crypto.SHA256Hex([]byte(fmt.Sprint(i)))
		assets[i] = cbom.CycloneDXAsset{ID: fmt.Sprintf("a%d", i), Kind: "certificate-key", Location: fmt.Sprintf("host-%d.example:443", i),
			Algorithm: "RSA", KeyBits: 2048, CertificateFingerprint: fp, Strength: "acceptable", QuantumVulnerable: true}
		certificates[i] = cbom.CycloneDXCertificate{Fingerprint: fp, Subject: fmt.Sprintf("CN=host-%d.example", i), Issuer: "CN=Corp CA",
			NotAfter: w.clock.AddDate(1, 0, i%300), KeyRefs: []string{assets[i].ID}, Locations: []string{assets[i].Location}}
	}
	m.doc = cbom.CycloneDXWith(assets, cbom.CycloneDXSupplement{Certificates: certificates}, cbom.CycloneDXMeta{SerialUUID: uuid.NewString(), GeneratedAt: w.clock})
	step := func(name string, do func()) {
		start := time.Now()
		do()
		t.Logf("%s: %d entries in %s", name, n, time.Since(start).Round(time.Millisecond))
	}
	var bundle Bundle
	step("export and sign", func() { bundle = w.export(m) })
	t.Logf("bundle body: %d bytes", len(bundle.Body))
	step("first import", func() {
		if got, err := w.center.Import(ctx, center, m.id, bundle); err != nil || got.Added != n {
			t.Fatalf("import = %+v %v", got, err)
		}
	})
	step("unchanged import", func() { w.deliver(m) })
	step("picture", func() {
		if p := w.picture(all, "issuer"); p.Total.Items != n {
			t.Fatalf("total = %+v", p.Total)
		}
	})
	step("first page of items", func() {
		if _, err := w.center.Items(ctx, center, all, ItemFilter{Limit: 200}); err != nil {
			t.Fatal(err)
		}
	})
	step("csv export", func() {
		if _, err := w.center.Export(ctx, center, all, "csv"); err != nil {
			t.Fatal(err)
		}
	})
	step("evidence", func() {
		out, err := w.center.Evidence(ctx, center, all, "admin")
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("evidence table: %d bytes, manifest %d bytes", len(out.Table), len(out.Signed))
	})
	var chunks int
	if err := w.center.Log.Replay(ctx, 1, func(e events.Event) error {
		if e.TenantID == center && e.Type == EventImportChunk {
			chunks++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	t.Logf("chunk events: %d", chunks)
}

// Erasing an organization takes its estate rows, the sealed access keys too.
func TestEstateGoesWithItsOrganization(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	m := w.join("germany", "emea", everyPart)
	m.doc = inventory("a", "active")
	w.deliver(m)
	tx, err := w.center.Store.SystemPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	offboarded := events.Event{Type: projections.EventTenantOffboarded, TenantID: center}
	if err := NewProjection(w.center.Store).ApplyTx(ctx, tx, offboarded); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM estate_facts) + (SELECT count(*) FROM estate_installations)`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("left %d %v", left, err)
	}
}
