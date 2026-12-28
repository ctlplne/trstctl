// SPDX-License-Identifier: LicenseRef-trstctl-EE

package adcsforests

import (
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
)

// A forest with more sites of one issuer than one move holds: the plan names them all, says how
// many wait, and a site that a move could not take does not keep the others waiting.
// TRSTCTL_MOVE_SITES measures a larger forest.
func TestALargeForestPlansEverySiteAndStartsAWave(t *testing.T) {
	sites := 250
	if n, err := strconv.Atoi(os.Getenv("TRSTCTL_MOVE_SITES")); err == nil {
		sites = n
	}
	w := newWorld(t)
	a := w.forest("alpha", "a.example", configA)
	w.read(a.ID, report(configA, "1", w.clock.Add(100*24*time.Hour)))
	w.exec(`INSERT INTO adcs_forest_certs (tenant_id, forest_id, ca_config, request_id, serial, template, requester, common_name, not_after, read_id)
		SELECT tenant_id, forest_id, ca_config, n + 100, to_hex(n), template, requester, 'web' || n, not_after, read_id
		  FROM adcs_forest_certs, generate_series(2, $2::int) n WHERE tenant_id = $1 AND serial = '1'`, w.tenant, sites)
	w.exec(`INSERT INTO certificates (id, tenant_id, subject, issuer, serial, fingerprint)
		SELECT md5('c' || n)::uuid, $1, 'CN=web', $3, to_hex(n), encode(sha256(convert_to('web' || lpad(n::text, 5, '0') || '.a.example', 'UTF8')), 'hex') FROM generate_series(1, $2::int) n`, w.tenant, sites, issuerA)
	for n := 1; n <= sites; n++ {
		name := fmt.Sprintf("web%05d.a.example", n)
		w.moves.sites[issuerA] = append(w.moves.sites[issuerA], api.MoveSite{Key: "file:00000000-0000-4000-8000-000000000001:/srv/tls/" + name + ".crt",
			Kind: "found", Name: name, Place: "web: /srv/tls/" + name + ".crt",
			Fingerprint: crypto.SHA256Hex([]byte(name))})
	}
	timed := func(what string, do func()) {
		t.Helper()
		began := time.Now()
		do()
		t.Logf("MEASURED %d sites: %s %s", sites, what, time.Since(began).Round(10*time.Millisecond))
	}
	pid, approve := w.onePlan(Group{ForestID: a.ID, CAConfig: configA, IssuerID: "new-ca"})
	timed("read and approval of the group", approve)
	var preview ProgramPreview
	var err error
	timed("preview of the program", func() { preview, err = w.s.Preview(w.moves, w.request(), w.tenant, pid) })
	if err != nil || len(preview.Groups[0].Pending) != sites || preview.Groups[0].Held != sites-100 || len(preview.Groups[0].Planned) != 100 {
		t.Fatalf("preview: pending %d, held %d, planned %d: %v", len(preview.Groups[0].Pending), preview.Groups[0].Held, len(preview.Groups[0].Planned), err)
	}
	var first WaveResult
	timed("start of the wave", func() { first, err = w.s.StartWave(w.moves, w.request(), w.tenant, pid, "operator", 1) })
	if err != nil || !first.Groups[0].Started || first.Groups[0].Sites != 100 {
		t.Fatalf("first start: %+v %v", first, err)
	}
	// The double could not take the first site of the move; the rest serve.
	blocked := w.moves.starts[0].Sites[0].Key
	for _, move := range w.moves.moves {
		move.Sites[0].State = "cannot_move"
	}
	program, err := w.s.Program(w.ctx, w.moves, w.tenant, pid)
	if err != nil || program.Groups[0].State != "approved" || len(program.Groups[0].Pending) != sites-99 {
		t.Fatalf("after the first start: %s, %d pending: %v", program.Groups[0].State, len(program.Groups[0].Pending), err)
	}
	second, err := w.s.StartWave(w.moves, w.request(), w.tenant, pid, "operator", 1)
	if err != nil || !second.Groups[0].Started {
		t.Fatalf("second start: %+v %v", second, err)
	}
	for _, choice := range w.moves.starts[1].Sites {
		if choice.Key == blocked && len(program.Groups[0].Pending) > 100 {
			t.Fatal("the site that could not be taken was tried again ahead of the others")
		}
	}
}
