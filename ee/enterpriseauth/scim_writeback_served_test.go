// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/store"
)

// scimDirectoryDouble stands in for the directory's own SCIM endpoint: it
// answers the filter lookup, records every PATCH, and reads the user back.
type scimDirectoryDouble struct {
	mu      sync.Mutex
	users   map[string]map[string]any // id -> resource
	byName  map[string]string
	patches []map[string]any
	bearer  string
	refused int
}

// accept makes the directory accept only bearer from now on (A207-L1).
func (d *scimDirectoryDouble) accept(bearer string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.bearer = bearer
}

func (d *scimDirectoryDouble) handle(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+d.bearer {
		d.refused++
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/scim+json")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/scim/v2/Users":
		filter := r.URL.Query().Get("filter")
		name := strings.Trim(strings.TrimPrefix(filter, "userName eq "), `"`)
		resources := []any{}
		if id, ok := d.byName[name]; ok {
			resources = append(resources, d.users[id])
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"}, "totalResults": len(resources), "startIndex": 1, "itemsPerPage": len(resources), "Resources": resources})
	case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/scim/v2/Users/"):
		id := strings.TrimPrefix(r.URL.Path, "/scim/v2/Users/")
		user, ok := d.users[id]
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		var patch struct {
			Operations []struct {
				Op    string `json:"op"`
				Path  string `json:"path"`
				Value any    `json:"value"`
			} `json:"Operations"`
		}
		if err := json.NewDecoder(r.Body).Decode(&patch); err != nil || len(patch.Operations) == 0 {
			http.Error(w, "bad patch", http.StatusBadRequest)
			return
		}
		// This fixture only implements replacement of the active flag and
		// the role list. Validate every operation before applying any of them.
		applied := map[string]any{"id": id}
		for _, op := range patch.Operations {
			_, flag := op.Value.(bool)
			_, list := op.Value.([]any)
			validValue := op.Path == "active" && flag || op.Path == "roles" && list
			if op.Op != "replace" || !validValue {
				http.Error(w, "unsupported operation", http.StatusBadRequest)
				return
			}
			applied[op.Path] = op.Value
		}
		for _, op := range patch.Operations {
			user[op.Path] = op.Value
		}
		d.patches = append(d.patches, applied)
		_ = json.NewEncoder(w).Encode(user)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/scim/v2/Users/"):
		id := strings.TrimPrefix(r.URL.Path, "/scim/v2/Users/")
		user, ok := d.users[id]
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(user)
	default:
		http.NotFound(w, r)
	}
}

// A73: a tenant's SCIM token may name the directory's own SCIM endpoint. A
// change an operator makes in trstctl to a directory-owned member — roles, or
// offboarding — is written back to the directory's User through the outbox,
// read back, and recorded as audit evidence; a change the directory itself
// pushed is never echoed back, and a member the directory does not own is
// left alone.
func TestServedSCIMWritebackPushesLocalMemberChangesToTheDirectory(t *testing.T) {
	checkServedSCIMWriteback(t, false)
}

// A grant waiting for the directory must use the latest membership when it
// finally runs. A role kept on the local tombstone is historical information.
func TestServedSCIMWritebackOffboardBeforeGrantDelivery(t *testing.T) {
	checkServedSCIMWriteback(t, true)
}

func checkServedSCIMWriteback(t *testing.T, holdGrant bool) {
	t.Helper()
	if testing.Short() {
		t.Skip("starts an embedded PostgreSQL and embedded NATS; skipped in -short")
	}
	ctx := context.Background()
	const tenantID = "11111111-1111-1111-1111-111111111111"
	const scimToken = "scim-writeback-inbound"          // #nosec G101 -- fabricated fixture credential (CWE-798)
	const directoryBearer = "directory-outbound-bearer" // #nosec G101 -- fabricated fixture credential (CWE-798)
	directory := &scimDirectoryDouble{bearer: directoryBearer, users: map[string]map[string]any{
		"dir-alice": {"id": "dir-alice", "userName": "alice@example.com", "active": true, "roles": []any{}},
	}, byName: map[string]string{"alice@example.com": "dir-alice"}}
	double := httptest.NewServer(http.HandlerFunc(directory.handle))
	defer double.Close()

	st := newServerTestStore(t)
	if err := st.UpsertTenant(ctx, store.Tenant{TenantID: tenantID, Name: "writeback"}); err != nil {
		t.Fatal(err)
	}
	adminToken := seedServedAPIToken(t, ctx, st, tenantID, "platform-admin", []string{"*"})
	dir := t.TempDir()
	if err := writeSecretFile(dir+"/scim.token", []byte(scimToken)); err != nil {
		t.Fatal(err)
	}
	if err := writeSecretFile(dir+"/writeback.token", []byte(directoryBearer)); err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewSessionIssuer([]byte("scim-writeback-session-secret-012345678"), time.Hour)
	deps := server.Deps{TenantAuthFactory: Build, Store: st,
		SCIM: config.SCIM{Enabled: true, Tokens: []config.SCIMToken{{
			Name: "okta", TenantID: tenantID, TokenFile: dir + "/scim.token",
			WritebackEndpoint: double.URL + "/scim/v2", WritebackTokenFile: dir + "/writeback.token",
		}}},
		APIOptions: []api.Option{api.WithAuth(api.AuthConfig{OIDCEnabled: true, Sessions: sessions})},
	}
	openAuthEventSource(t, &deps)
	srv, err := server.Build(ctx, deps)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Shutdown(context.Background()) }()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// The directory provisions alice; nothing is written back for its own push.
	created := doSCIM(t, ts, http.MethodPost, "/scim/v2/Users", scimToken, "wb-create", map[string]any{
		"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, "userName": "alice@example.com", "displayName": "Alice", "active": true,
	})
	if created.Code != http.StatusCreated {
		t.Fatalf("provision alice = %d %s", created.Code, created.Body)
	}
	if err := srv.Drain(ctx); err != nil {
		t.Fatalf("drain: %v", err)
	}
	if n := len(directory.patches); n != 0 {
		t.Fatalf("the directory's own push was echoed back: %d patches", n)
	}

	// An operator grants viewer here: the directory's User gets the role.
	code, body := doBearer(t, ts, http.MethodPut, "/api/v1/access/members/"+url.PathEscape("alice@example.com"), adminToken, "wb-grant", map[string]any{"roles": []string{"viewer"}, "display_name": "Alice"})
	if code != http.StatusOK {
		t.Fatalf("grant viewer = %d %s", code, body)
	}
	var patches []map[string]any
	if !holdGrant {
		if err := srv.Drain(ctx); err != nil {
			t.Fatalf("drain after grant: %v", err)
		}
		directory.mu.Lock()
		patches = append([]map[string]any(nil), directory.patches...)
		directory.mu.Unlock()
		if len(patches) != 1 || patches[0]["id"] != "dir-alice" || patches[0]["active"] != true {
			t.Fatalf("directory patches after the grant = %+v, want one on dir-alice with active true", patches)
		}
		if encoded, _ := json.Marshal(patches[0]["roles"]); !bytes.Contains(encoded, []byte(`"value":"viewer"`)) {
			t.Fatalf("written roles = %s, want viewer", encoded)
		}
	} else {
		directory.mu.Lock()
		writes := len(directory.patches)
		directory.mu.Unlock()
		if writes != 0 {
			t.Fatalf("before offboarding, directory received %d writes, want none", writes)
		}
	}

	// The operator offboards alice here: the directory's User goes inactive.
	code, body = doBearer(t, ts, http.MethodPost, "/api/v1/access/members/"+url.PathEscape("alice@example.com")+"/offboard", adminToken, "wb-offboard", map[string]any{"reason": "left the team"})
	if code != http.StatusOK {
		t.Fatalf("offboard = %d %s", code, body)
	}
	if err := srv.Drain(ctx); err != nil {
		t.Fatalf("drain after offboard: %v", err)
	}
	directory.mu.Lock()
	patches = append([]map[string]any(nil), directory.patches...)
	directory.mu.Unlock()
	if len(patches) != 2 || patches[1]["active"] != false {
		t.Fatalf("directory patches after the offboard = %+v, want a second one with active false", patches)
	}

	first := 1
	if holdGrant {
		first = 0
	}
	for i, patch := range patches[first:] {
		roles, ok := patch["roles"].([]any)
		t.Logf("directory PATCH %d after offboard: active=%v roles=%v", i+1, patch["active"], patch["roles"])
		if patch["id"] != "dir-alice" || patch["active"] != false || !ok || len(roles) != 0 {
			t.Errorf("directory patch %d after offboard = %+v, want inactive and no assigned roles", i+1, patch)
		}
	}
	directory.mu.Lock()
	user := directory.users["dir-alice"]
	active, assigned := user["active"], user["roles"]
	directory.mu.Unlock()
	if roles, ok := assigned.([]any); active != false || !ok || len(roles) != 0 {
		t.Errorf("directory state after offboard: active=%v roles=%v, want inactive and no assigned roles", active, assigned)
	}

	// A member the directory does not own is never written back.
	code, body = doBearer(t, ts, http.MethodPut, "/api/v1/access/members/local-operator", adminToken, "wb-local", map[string]any{"roles": []string{"viewer"}, "display_name": "Local"})
	if code != http.StatusOK {
		t.Fatalf("local member = %d %s", code, body)
	}
	if err := srv.Drain(ctx); err != nil {
		t.Fatalf("drain after local member: %v", err)
	}
	if n := len(directory.patches); n != 2 {
		t.Fatalf("a member the directory does not own was written back: %d patches", n)
	}

	// Every writeback is audit evidence with the readback's verdict.
	var written, offboarded int
	if err := deps.Log.Replay(ctx, 0, func(ev events.Event) error {
		if ev.TenantID != tenantID || ev.Type != projections.EventSCIMWritebackRecorded {
			return nil
		}
		var recorded projections.SCIMWritebackRecorded
		if err := json.Unmarshal(ev.Data, &recorded); err != nil {
			return err
		}
		if recorded.Status != "written" || recorded.DirectoryUserID != "dir-alice" || recorded.Subject != "alice@example.com" {
			t.Fatalf("writeback record = %+v", recorded)
		}
		t.Logf("audit record change=%s status=%s active=%t roles=%v", recorded.Change, recorded.Status, recorded.Active, recorded.Roles)
		if (holdGrant || recorded.Change == "offboard") && (recorded.Active || len(recorded.Roles) > 0) {
			t.Errorf("audit reports %s after offboard with active=%t roles=%v", recorded.Change, recorded.Active, recorded.Roles)
		}
		switch recorded.Change {
		case "upsert":
			written++
		case "offboard":
			offboarded++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if written != 1 || offboarded != 1 {
		t.Fatalf("writeback records: upsert %d offboard %d, want one each", written, offboarded)
	}
}

// Empty roles may be omitted by the directory, but only an explicit false
// confirms that it actually disabled the user.
func TestSCIMOffboardRequiresExplicitInactiveReadback(t *testing.T) {
	path := t.TempDir() + "/directory.token"
	if err := writeSecretFile(path, []byte(t.Name())); err != nil {
		t.Fatal(err)
	}
	bearer, err := newSCIMWritebackBearer(path)
	if err != nil {
		t.Fatal(err)
	}
	defer bearer.destroy()
	for _, tc := range []struct {
		name, result string
		ok           bool
	}{
		{"inactive", `{"id":"a","active":false}`, true},
		{"null-roles", `{"id":"a","active":false,"roles":null}`, true},
		{"empty-roles", `{"id":"a","active":false,"roles":[]}`, true},
		{"case-sensitive-id", `{"id":"A","active":false}`, false},
		{"missing-id", `{"active":false}`, false},
		{"another-user", `{"id":"b","active":false}`, false},
		{"empty-response", "", false},
		{"missing", `{"id":"a"}`, false},
		{"null", `{"id":"a","active":null}`, false},
		{"still-active", `{"id":"a","active":true}`, false},
		{"retained", `{"id":"a","active":false,"roles":[{"value":"viewer"}]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/scim+json")
				switch r.Method + " " + r.URL.Path {
				case "GET /Users":
					_, _ = w.Write([]byte(`{"totalResults":1,"Resources":[{"id":"a","userName":"alice@example.com"}]}`))
				case "PATCH /Users/a":
					var patch struct {
						Operations []struct {
							Op, Path string
							Value    any
						}
					}
					if err := json.NewDecoder(r.Body).Decode(&patch); err != nil || len(patch.Operations) != 2 {
						t.Error("missing offboarding operations")
						http.Error(w, "invalid", http.StatusBadRequest)
						return
					}
					w.WriteHeader(http.StatusNoContent)
				case "GET /Users/a":
					_, _ = w.Write([]byte(tc.result))
				default:
					http.NotFound(w, r)
				}
			}))
			defer dir.Close()
			target := scimWritebackTarget{Endpoint: dir.URL, bearer: bearer, client: dir.Client()}
			_, err := (&scimWriteback{}).writeUser(t.Context(), target, &store.SCIMIdentity{UserName: "alice@example.com"}, false, nil)
			if (err == nil) != tc.ok {
				t.Fatalf("offboard readback %s accepted=%t, want %t (err=%v)", tc.name, err == nil, tc.ok, err)
			}
		})
	}
}

// A directory may ignore a filter. A single result is safe to mutate only
// when its login binding matches the one supplied by the provisioning token.
func TestSCIMWritebackChecksDirectoryBinding(t *testing.T) {
	path := t.TempDir() + "/directory.token"
	if err := writeSecretFile(path, []byte(t.Name())); err != nil {
		t.Fatal(err)
	}
	bearer, err := newSCIMWritebackBearer(path)
	if err != nil {
		t.Fatal(err)
	}
	defer bearer.destroy()
	const literal = `DOMAIN\a"lice & partner`
	for _, tc := range []struct {
		name, attribute, requested, returned string
		allow                                bool
	}{
		{"name-case", "userName", "Alice", "ALICE", true},
		{"name-escaped", "userName", literal, literal, true},
		{"name-missing", "userName", "Alice", "", false},
		{"name-wrong", "userName", "Alice", "Bob", false},
		{"external-exact", "externalId", "Id-A", "Id-A", true},
		{"external-escaped", "externalId", literal, literal, true},
		{"external-missing", "externalId", "Id-A", "", false},
		{"external-wrong-case", "externalId", "Id-A", "id-a", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var patches atomic.Int32
			var lookups atomic.Int32
			dir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/scim+json")
				switch r.Method + " " + r.URL.Path {
				case "GET /Users":
					lookups.Add(1)
					attribute, literal, ok := strings.Cut(r.URL.Query().Get("filter"), " eq ")
					var value string
					if !ok || attribute != tc.attribute || json.Unmarshal([]byte(literal), &value) != nil || value != tc.requested {
						t.Error("filter failed to round-trip the complete JSON string")
						http.Error(w, "invalid filter", http.StatusBadRequest)
						return
					}
					user := map[string]string{"id": "a"}
					if tc.attribute == "externalId" {
						user["userName"] = "Alice"
					}
					if tc.returned != "" {
						user[tc.attribute] = tc.returned
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"totalResults": 1, "Resources": []any{user}})
				case "PATCH /Users/a":
					patches.Add(1)
					w.WriteHeader(http.StatusNoContent)
				case "GET /Users/a":
					_, _ = w.Write([]byte(`{"id":"a","active":false}`))
				default:
					t.Error("unexpected request")
					http.NotFound(w, r)
				}
			}))
			defer dir.Close()
			identity := &store.SCIMIdentity{SubjectAttribute: tc.attribute, UserName: tc.requested}
			if tc.attribute == "externalId" {
				identity.UserName = "Alice"
				identity.ExternalID = tc.requested
			}
			target := scimWritebackTarget{Endpoint: dir.URL, SubjectAttribute: tc.attribute, bearer: bearer, client: dir.Client()}
			id, err := (&scimWriteback{}).writeUser(t.Context(), target, identity, false, nil)
			if lookups.Load() != 1 {
				t.Fatal("expected one directory lookup")
			}
			if tc.allow {
				if err != nil || patches.Load() != 1 || id != "a" {
					t.Fatalf("expected one update of the matched user, patches=%d, id=%q, err=%v", patches.Load(), id, err)
				}
			} else {
				var refused scimWritebackRefused
				if !errors.As(err, &refused) || patches.Load() != 0 || id != "" {
					t.Fatalf("unconfirmed binding required a refusal before PATCH, patches=%d, id=%q, err=%v", patches.Load(), id, err)
				}
			}
		})
	}
}

// A successful PATCH followed by an inconclusive GET may already have
// disabled the user. The audit must show refusal to confirm the write, and
// the outbox must not treat it as proof that no external change occurred.
func TestSCIMWritebackAfterPatchIsNotDefiniteNoEffect(t *testing.T) {
	const tenantID = "11111111-1111-1111-1111-111111111111"
	const subject = "alice@example.com"
	ctx := t.Context()
	deps := server.Deps{Store: newServerTestStore(t)}
	openAuthEventSource(t, &deps)
	registerSignInTenants(t, deps, tenantID)
	orch := orchestrator.NewOrchestrator(deps.Log, deps.Store, orchestrator.NewOutbox(deps.Store))
	identity := &store.SCIMIdentity{UserName: subject, SubjectAttribute: "userName"}
	if _, _, err := orch.OffboardSCIMTenantMember(ctx, tenantID, subject, "left", identity); err != nil {
		t.Fatal(err)
	}
	path := t.TempDir() + "/directory.token"
	if err := writeSecretFile(path, []byte(t.Name())); err != nil {
		t.Fatal(err)
	}
	bearer, err := newSCIMWritebackBearer(path)
	if err != nil {
		t.Fatal(err)
	}
	defer bearer.destroy()
	dir := &scimDirectoryDouble{bearer: t.Name(), byName: map[string]string{subject: "a"}, users: map[string]map[string]any{
		"a": {"id": "a", "userName": subject, "active": true, "roles": []any{map[string]any{"value": "viewer"}}},
	}}
	var reads atomic.Int32
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/scim/v2/Users/a" {
			reads.Add(1)
			w.Header().Set("Content-Type", "application/scim+json")
			_, _ = w.Write([]byte(`{"id":"a"}`))
			return
		}
		dir.handle(w, r)
	}))
	defer remote.Close()
	worker := newSCIMWriteback(api.SCIMWritebackDeps{Store: deps.Store, Orchestrator: orch, HTTPClient: remote.Client()}, map[string]scimWritebackTarget{
		tenantID: {Endpoint: remote.URL + "/scim/v2", bearer: bearer},
	})
	payload, err := json.Marshal(orchestrator.SCIMWritebackIntent{Subject: subject, Change: "offboard"})
	if err != nil {
		t.Fatal(err)
	}
	err = worker.Deliver(ctx, orchestrator.Message{TenantID: tenantID, Destination: orchestrator.DestinationSCIMWriteback, Payload: payload})
	dir.mu.Lock()
	changed := len(dir.patches) == 1 && dir.users["a"]["active"] == false
	dir.mu.Unlock()
	if !changed || reads.Load() != 1 {
		t.Fatalf("expected an applied PATCH and one inconclusive GET, err=%v", err)
	}
	if err == nil || orchestrator.IsDefiniteNoEffect(err) {
		t.Errorf("applied PATCH with incomplete readback must remain unconfirmed, err=%v", err)
	}
	var records int
	if err := deps.Log.Replay(ctx, 0, func(ev events.Event) error {
		if ev.TenantID != tenantID || ev.Type != projections.EventSCIMWritebackRecorded {
			return nil
		}
		var record projections.SCIMWritebackRecorded
		if err := json.Unmarshal(ev.Data, &record); err != nil {
			return err
		}
		records++
		if record.Status != "refused" || record.DirectoryUserID != "a" || record.Subject != subject || record.Active || len(record.Roles) != 0 {
			t.Errorf("unconfirmed writeback recorded incorrectly: %+v", record)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if records != 1 {
		t.Fatalf("got %d writeback audit records, want one", records)
	}
}

// Changing a tenant token's subject mapping must not redirect an old job to
// an account found through a different attribute.
func TestSCIMWritebackChangedMappingStopsBeforeLookup(t *testing.T) {
	path := t.TempDir() + "/directory.token"
	if err := writeSecretFile(path, []byte(t.Name())); err != nil {
		t.Fatal(err)
	}
	bearer, err := newSCIMWritebackBearer(path)
	if err != nil {
		t.Fatal(err)
	}
	defer bearer.destroy()
	dir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("directory contacted despite changed mapping")
		http.Error(w, "unexpected", http.StatusBadRequest)
	}))
	defer dir.Close()
	identity := &store.SCIMIdentity{SubjectAttribute: "userName", UserName: "alice@example.com", ExternalID: "legacy-123"}
	target := scimWritebackTarget{Endpoint: dir.URL, SubjectAttribute: "externalId", bearer: bearer, client: dir.Client()}
	_, err = (&scimWriteback{}).writeUser(t.Context(), target, identity, false, nil)
	var refused scimWritebackRefused
	if !errors.As(err, &refused) {
		t.Fatalf("expected a local refusal of changed binding, got %v", err)
	}
}
