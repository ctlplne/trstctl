// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
)

const (
	erasedAccount = "dana.leaver"
	erasedDisplay = "Dana Leaver"
	erasedMail    = "dana.leaver@example.test"
)

// personForms are the spellings under which a name can sit in stored bytes: as written, in
// other cases, escaped for an address, in hexadecimal as a byte column prints, and inside
// base64 at each of the three alignments.
func personForms() map[string]string {
	forms := map[string]string{}
	for _, name := range []string{erasedAccount, erasedDisplay, erasedMail, "DANA.LEAVER", "DANA LEAVER", "dana leaver"} {
		forms[name] = name
		forms["query escaped "+name] = url.QueryEscape(name)
		forms["path escaped "+name] = url.PathEscape(name)
		forms["hexadecimal "+name] = hex.EncodeToString([]byte(name))
		for offset := range 3 {
			padded := append(bytes.Repeat([]byte{'x'}, offset), name...)
			// The first and last groups depend on the neighbours; the middle does not.
			encoded := base64.RawStdEncoding.EncodeToString(padded)
			middle := encoded[(offset*4+2)/3 : len(padded)*4/3]
			forms[fmt.Sprintf("base64 %d %s", offset, name)] = middle
			forms[fmt.Sprintf("base64url %d %s", offset, name)] = strings.NewReplacer("+", "-", "/", "_").Replace(middle)
		}
	}
	return forms
}

func findPerson(data []byte) string {
	var found []string
	for form, value := range personForms() {
		if bytes.Contains(data, []byte(value)) {
			found = append(found, form)
		}
	}
	slices.Sort(found)
	return strings.Join(found, ", ")
}

// personInDatabase reads every row of every table as text and says which columns name the person.
func personInDatabase(t *testing.T, st *store.Store) []string {
	t.Helper()
	ctx := context.Background()
	rows, err := st.SystemPool().Query(ctx, `
		SELECT c.table_name, c.column_name
		  FROM information_schema.columns c
		  JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name
		 WHERE c.table_schema = 'public' AND t.table_type = 'BASE TABLE' ORDER BY 1, 2`)
	if err != nil {
		t.Fatal(err)
	}
	type column struct{ table, name string }
	columns, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (column, error) {
		var c column
		return c, row.Scan(&c.table, &c.name)
	})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, c := range columns {
		values, err := st.SystemPool().Query(ctx, fmt.Sprintf(`SELECT %s::text FROM %s WHERE %s IS NOT NULL`,
			pgx.Identifier{c.name}.Sanitize(), pgx.Identifier{c.table}.Sanitize(), pgx.Identifier{c.name}.Sanitize()))
		if err != nil {
			t.Fatalf("read %s.%s: %v", c.table, c.name, err)
		}
		texts, err := pgx.CollectRows(values, pgx.RowTo[string])
		if err != nil {
			t.Fatalf("read %s.%s: %v", c.table, c.name, err)
		}
		for _, text := range texts {
			data := []byte(text)
			if raw, err := hex.DecodeString(strings.TrimPrefix(text, `\x`)); strings.HasPrefix(text, `\x`) && err == nil {
				data = raw
			}
			if found := findPerson(data); found != "" {
				out = append(out, fmt.Sprintf("%s.%s [%s] %.300s", c.table, c.name, found, data))
				break
			}
		}
	}
	return out
}

func personInEvents(t *testing.T, log *events.Log) []string {
	t.Helper()
	seen := map[string]string{}
	if err := log.Replay(context.Background(), 0, func(e events.Event) error {
		actor, err := json.Marshal(e.Actor)
		if err != nil {
			return err
		}
		if found := findPerson(append(actor, e.Data...)); found != "" {
			seen[e.Type] = fmt.Sprintf("[%s] %.300s %.400s", found, actor, e.Data)
		}
		return nil
	}); err != nil {
		t.Fatalf("replay: %v", err)
	}
	var out []string
	for kind, detail := range seen {
		out = append(out, kind+" "+detail)
	}
	slices.Sort(out)
	return out
}

func personInFiles(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	if err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := os.ReadFile(path) // #nosec G122 G304 -- the test's own temporary files (CWE-22, CWE-367)
		if err != nil {
			return err
		}
		if found := findPerson(data); found != "" {
			out = append(out, fmt.Sprintf("%s [%s]", strings.TrimPrefix(path, dir), found))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// After a full working life and an erasure, no form of the person's names is left in the
// database, the event history, its files, or a backup of either that is restored.
func TestServedErasedPersonIsGoneFromEverythingStored(t *testing.T) {
	ctx := context.Background()
	const tenantID = "f7000000-0000-4000-8000-000000000001"
	st := newServerTestStore(t)
	auditKey, err := jose.GenerateRSASigningKey("erase-everywhere")
	if err != nil {
		t.Fatal(err)
	}
	logDir := t.TempDir()
	// The log admits appends as the served program does, which stored secrets need.
	deps := Deps{Store: st, AuditSigningKey: auditKey, EnablePolicyGate: true, RequireApproval: true, RequiredApprovals: 1}
	withSecretsEnabled(t, nil)(&deps)
	registry, err := tenantseal.NewLocalWrapperRegistry(nil)
	if err != nil {
		t.Fatal(err)
	}
	custody, err := tenantseal.NewAccess(st, deps.KEK, registry)
	if err != nil {
		t.Fatal(err)
	}
	deps.TenantCrypto = custody
	admission := events.WithAppendAdmission(restoreEventIngressAdmissionWithCustody(st, func() tenantseal.Access { return custody },
		func() *projections.Projector { return projections.New(st) }))
	log, err := openHistoryAwareEventLog(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: logDir}, st, auditKey,
		admission, events.WithRequiredAppendAdmission())
	if err != nil {
		t.Fatal(err)
	}
	registerServerTestTenant(t, st, log, tenantID, "history")
	deps.Log = log
	srv, err := Build(ctx, deps)
	if err != nil {
		_ = log.Close()
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		ts.Close()
		_ = srv.Shutdown(context.Background())
	})
	h := &servedHarness{srv: srv, ts: ts, tenant: tenantID, log: log, store: st}

	admin := seedScopedTokenSubject(t, st, tenantID, "first-admin", "*")
	other := seedScopedTokenSubject(t, st, tenantID, "second-admin", "*")
	keys := 0
	call := func(method, path, token string, body any) (int, []byte) {
		t.Helper()
		keys++
		return secretsReqKey(t, h, method, path, token, fmt.Sprintf("erase-%d", keys), body)
	}
	must := func(method, path, token string, body any) []byte {
		t.Helper()
		status, raw := call(method, path, token, body)
		if status >= 300 {
			t.Fatalf("%s %s: %d %s", method, path, status, raw)
		}
		return raw
	}
	pending := regexp.MustCompile(`request_id=([0-9a-f-]+) intent_digest=(sha256:[0-9a-f]+)`)
	// decided sends a change and, where a second person decides it, has one approve it with a
	// reason that names the person, and sends it again.
	decided := func(method, path string, body any) []byte {
		t.Helper()
		keys++
		key := fmt.Sprintf("erase-%d", keys)
		status, raw := secretsReqKey(t, h, method, path, admin, key, body)
		if found := pending.FindSubmatch(raw); status == http.StatusForbidden && found != nil {
			must(http.MethodPost, "/api/v1/approval-requests/"+string(found[1])+"/approvals", other,
				map[string]any{"intent_digest": string(found[2]), "reason": "Checked with Dana Leaver (dana.leaver@example.test)"})
			status, raw = secretsReqKey(t, h, method, path, admin, key, body)
		}
		if status >= 300 {
			t.Fatalf("%s %s: %d %s", method, path, status, raw)
		}
		return raw
	}
	id := func(raw []byte) string {
		t.Helper()
		var out struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(raw, &out); err != nil || out.ID == "" {
			t.Fatalf("no id in %s", raw)
		}
		return out.ID
	}
	must(http.MethodPut, "/api/v1/access/members/first-admin", other, map[string]any{"roles": []string{"admin"}, "reason": "first"})
	must(http.MethodPut, "/api/v1/access/members/second-admin", admin, map[string]any{"roles": []string{"admin"}, "reason": "second"})
	decided(http.MethodPut, "/api/v1/access/members/"+erasedAccount, map[string]any{
		"display_name": erasedDisplay, "email": erasedMail, "roles": []string{"operator"}, "reason": "Dana Leaver joins the team",
	})
	dana := seedScopedTokenSubject(t, st, tenantID, erasedAccount, "certs:request", "certs:read", "secrets:read", "secrets:write", "owners:write", "owners:read")

	owner := id(must(http.MethodPost, "/api/v1/owners", admin, map[string]any{"kind": "user", "name": erasedDisplay, "email": erasedMail}))
	team := id(must(http.MethodPost, "/api/v1/owners", admin, map[string]any{"kind": "team", "name": "Platform", "email": "platform@example.test"}))
	must(http.MethodPost, "/api/v1/secrets/store", dana, map[string]any{"name": "platform/deploy-token", "owner_id": team, "value": "not-a-person"})
	must(http.MethodGet, "/api/v1/secrets/store/platform/deploy-token", dana, nil)
	request := id(must(http.MethodPost, "/api/v1/issuance-requests", dana, map[string]any{
		"subject": "tool.platform.example.test", "owner_id": owner, "justification": "Dana Leaver needs it for the deploy tool",
	}))
	must(http.MethodPost, "/api/v1/issuance-requests/"+request+"/deny", other, map[string]any{"reason": "dana.leaver@example.test should ask the team lead"})
	must(http.MethodPost, "/api/v1/issuance-requests", dana, map[string]any{
		"subject": "tool2.platform.example.test", "owner_id": team, "justification": "For Dana Leaver's second tool",
	})
	review := must(http.MethodPost, "/api/v1/access/reviews/generate", admin,
		map[string]any{"name": "everybody, with Dana Leaver", "source": "people_and_keys", "reviewer_subject": "second-admin"})
	var generated struct {
		Campaign q1Campaign `json:"campaign"`
	}
	if err := json.Unmarshal(review, &generated); err != nil {
		t.Fatal(err)
	}
	for _, item := range generated.Campaign.Items {
		if strings.HasSuffix(item.NHIID, ":"+erasedAccount) && strings.HasPrefix(item.NHIID, "member-role:") {
			must(http.MethodPost, "/api/v1/access/reviews/"+generated.Campaign.ID+"/items/"+item.ItemID+"/decision", other,
				map[string]any{"decision": "certified", "reason": "Dana Leaver is still on the team"})
		}
	}
	if err := srv.DrainCredentialUsage(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := st.WriteReadModelSnapshots(ctx); err != nil {
		t.Fatalf("snapshot: %v", err)
	}

	must(http.MethodPost, "/api/v1/access/members/"+erasedAccount+"/offboard", admin, map[string]any{"reason": "Dana Leaver left"})
	erasure := reviewedErasure(t, ts, admin, map[string]string{"subject": erasedAccount, "reason": "Dana Leaver asked for erasure"})
	decided(http.MethodPost, "/api/v1/privacy/subject-erasures", erasure)

	check := func(when string, found []string) {
		t.Helper()
		if len(found) > 0 {
			t.Errorf("%s still names the person in %d places:\n%s", when, len(found), strings.Join(found, "\n"))
		}
	}
	check("the database", personInDatabase(t, st))
	check("the event history", personInEvents(t, log))
	check("the event files", personInFiles(t, logDir))

	// Somebody writes the name again. A second erasure takes it out, under a name that no
	// member has any more.
	must(http.MethodPost, "/api/v1/issuance-requests", admin, map[string]any{
		"subject": "tool3.platform.example.test", "owner_id": team, "justification": "Replaces what Dana Leaver ran",
	})
	again := reviewedErasure(t, ts, admin, map[string]string{"subject": erasedDisplay, "reason": "written again"})
	decided(http.MethodPost, "/api/v1/privacy/subject-erasures", again)
	check("the database after the second erasure", personInDatabase(t, st))
	check("the event history after the second erasure", personInEvents(t, log))

	// A snapshot taken now must be clean too.
	if _, err := st.WriteReadModelSnapshots(ctx); err != nil {
		t.Fatalf("snapshot after the erasure: %v", err)
	}
	check("the database with a new snapshot", personInDatabase(t, st))

	var eventBackup, stateBackup bytes.Buffer
	if _, err := backup.WriteLog(ctx, log, &eventBackup); err != nil {
		t.Fatalf("back up the history: %v", err)
	}
	if _, err := backup.WritePostgresState(ctx, st, &stateBackup); err != nil {
		t.Fatalf("back up the database state: %v", err)
	}
	check("the history backup", nonEmpty(findPerson(eventBackup.Bytes())))
	check("the database state backup", nonEmpty(findPerson(stateBackup.Bytes())))
	restoredDir := t.TempDir()
	restoredLog, err := openHistoryAwareEventLog(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: restoredDir}, st, auditKey,
		events.WithFixtureAppendAdmission())
	if err != nil {
		t.Fatalf("open the restore target: %v", err)
	}
	defer func() { _ = restoredLog.Close() }()
	if _, err := backup.RestoreLog(ctx, restoredLog, bytes.NewReader(eventBackup.Bytes())); err != nil {
		t.Logf("restore the history: %v", err)
	}
	check("the restored history", personInEvents(t, restoredLog))
}

func nonEmpty(found string) []string {
	if found == "" {
		return nil
	}
	return []string{found}
}
