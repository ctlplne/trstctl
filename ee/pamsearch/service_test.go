// SPDX-License-Identifier: LicenseRef-trstctl-EE

package pamsearch

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	embeddedpostgres "trstctl.com/trstctl/third_party/embedded-postgres"
)

var testDSN string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "trstctl-ee-pamsearch-pg")
	if err != nil {
		panic(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	if port <= 0 || port > math.MaxUint16 {
		panic("free port out of range")
	}
	pg := embeddedpostgres.NewDatabase(embeddedpostgres.DefaultConfig().Ephemeral().
		Version(embeddedpostgres.V16).Port(uint32(port)).RuntimePath(dir + "/rt").DataPath(dir + "/data").
		BinariesPath(dir + "/bin").Logger(io.Discard).StartTimeout(60 * time.Second))
	if err := pg.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "embedded postgres start:", err)
		_ = os.RemoveAll(dir)
		os.Exit(1)
	}
	testDSN = fmt.Sprintf("postgres://postgres:postgres@localhost:%d/postgres", port)
	code := m.Run()
	_ = pg.Stop()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

type fakeRecordings struct {
	frames   map[string][]json.RawMessage
	searches []projections.PAMRecordingSearched
}

func (f *fakeRecordings) Available() bool { return true }

func (f *fakeRecordings) Frames(_ context.Context, _, sessionID string, from, _, _ int) ([]json.RawMessage, int, error) {
	all := f.frames[sessionID]
	if from >= len(all) {
		return nil, from, nil
	}
	return all[from:], len(all), nil
}

func (f *fakeRecordings) RecordSearch(_ context.Context, _ string, s projections.PAMRecordingSearched) error {
	f.searches = append(f.searches, s)
	return nil
}

func seedRecording(t *testing.T, st *store.Store, tenantID, targetType, targetID, status string) string {
	t.Helper()
	id, now := uuid.NewString(), time.Now().UTC().Add(-time.Hour)
	if err := st.WithTenant(t.Context(), tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), `INSERT INTO pam_sessions (tenant_id, id, target_type, target_id, role, status, subject, requested_by, started_at, expires_at)
			VALUES ($1::uuid, $2::uuid, $3, $4, 'user', 'revoked', 'alice', 'alice', $5, $5)`, tenantID, id, targetType, targetID, now); err != nil {
			return err
		}
		_, err := tx.Exec(t.Context(), `INSERT INTO pam_session_recordings (tenant_id, session_id, gateway_agent_id, status, started_at, last_chunk_at)
			VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $5)`, tenantID, id, uuid.NewString(), status, now)
		return err
	}); err != nil {
		t.Fatalf("seed recording: %v", err)
	}
	return id
}

// A search reads only the caller's tenant's recordings that still hold their
// objects, masks what it returns and records itself with the query masked.
func TestSearchIsTenantScopedMaskedAndRecorded(t *testing.T) {
	st, err := store.Open(t.Context(), testDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	mine, other := uuid.NewString(), uuid.NewString()
	for _, id := range []string{mine, other} {
		if err := st.UpsertTenant(t.Context(), store.Tenant{TenantID: id, Name: "search " + id}); err != nil {
			t.Fatal(err)
		}
	}
	sql := seedRecording(t, st, mine, "postgres", "pg-gw", "sealed")
	shell := seedRecording(t, st, mine, "ssh", "ssh-gw", "sealed")
	removed := seedRecording(t, st, mine, "ssh", "ssh-gw", "deleted")
	theirs := seedRecording(t, st, other, "ssh", "ssh-gw", "sealed")

	// A fake access key ID, built so no scanner reads the source as one.
	secret := "AKIA" + "ABCDEFGHIJKLMNOP"
	frame := func(v map[string]any) json.RawMessage {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	output := func(text string) json.RawMessage {
		return frame(map[string]any{"t": 1, "c": 1, "s": "out", "d": base64.StdEncoding.EncodeToString([]byte(text))})
	}
	recordings := &fakeRecordings{frames: map[string][]json.RawMessage{
		sql:     {frame(map[string]any{"t": 2, "c": 1, "e": "sql", "v": "SELECT 'needle-sql', '" + secret + "'"})},
		shell:   {output("needle-ssh\r\n")},
		removed: {output("needle-removed\r\n")},
		theirs:  {output("needle-other-tenant\r\n")},
	}}
	svc := &Service{candidates: storeCandidates(st), recordings: recordings}
	search := func(params url.Values) (api.PAMRecordingSearchResult, error) {
		return svc.SearchPAMRecordings(t.Context(), mine, "auditor", params)
	}

	found, err := search(url.Values{"q": {"needle"}})
	if err != nil || found.SessionsSearched != 2 || len(found.Items) != 2 {
		t.Fatalf("search = %v %+v", err, found)
	}
	for _, hit := range found.Items {
		if hit.SessionID != sql && hit.SessionID != shell {
			t.Fatalf("hit outside the tenant's live recordings: %+v", hit)
		}
		if strings.Contains(hit.Text, secret) {
			t.Fatalf("unmasked secret in a hit: %q", hit.Text)
		}
	}
	only, err := search(url.Values{"q": {"needle"}, "target_type": {"postgres"}})
	if err != nil || len(only.Items) != 1 || only.Items[0].SessionID != sql || only.Items[0].TargetID != "pg-gw" {
		t.Fatalf("one target type = %v %+v", err, only)
	}
	if _, err := search(url.Values{"q": {secret}}); err != nil {
		t.Fatal(err)
	}
	if n := len(recordings.searches); n != 3 || recordings.searches[0].Actor != "auditor" || recordings.searches[0].Query != "needle" ||
		recordings.searches[0].Matches != 2 || len(recordings.searches[0].MatchedSessions) != 2 || strings.Contains(recordings.searches[2].Query, secret) {
		t.Fatalf("recorded searches = %+v", recordings.searches)
	}
}

func TestSearchRefusesAQueryOutsideItsBounds(t *testing.T) {
	for _, params := range []url.Values{
		{"q": {"ab"}},
		{"q": {"needle"}, "sessions": {"201"}},
		{"q": {"needle"}, "limit": {"0"}},
		{"q": {"needle"}, "since": {"yesterday"}},
		{"q": {"needle"}, "since": {"2026-01-02T00:00:00Z"}, "until": {"2026-01-01T00:00:00Z"}},
	} {
		if _, err := parseQuery(params, time.Now()); api.ErrorStatus(err) != http.StatusBadRequest {
			t.Errorf("parseQuery(%v) = %v, want 400", params, err)
		}
	}
}
