// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/firstrun"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// from sends a request as if it came from the given source address, through the
// lab's trusted proxy.
func from(ip string) postOpts { return postOpts{headers: map[string]string{"X-Forwarded-For": ip}} }

func (c *claimLab) get(t *testing.T, path, token string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, c.h.ts.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// The administrator's credential is sealed in its event, and no audit reader,
// export, feed source or archive segment can show the hash or the sealed blob.
func TestServedAuditReadersNeverSeeTheAdministratorCredential(t *testing.T) {
	c, tenant := claimedLab(t)
	ctx := t.Context()

	// The event in the log carries a sealed hash, never a hash in clear.
	var credentialEvents int
	var sourceEventID string
	var sealedBlob []byte
	if err := c.h.log.Replay(ctx, 0, func(e events.Event) error {
		if e.Type != projections.EventLocalCredentialSet {
			return nil
		}
		credentialEvents++
		if e.SchemaVersion != projections.LocalCredentialGrantSchemaVersion {
			t.Errorf("credential event schema %d, want %d", e.SchemaVersion, projections.LocalCredentialGrantSchemaVersion)
		}
		if bytes.Contains(e.Data, []byte("argon2id")) {
			t.Errorf("the credential event carries a hash in clear: %s", e.Data)
		}
		var pl projections.LocalCredentialSet
		if err := json.Unmarshal(e.Data, &pl); err != nil || len(pl.SealedHash) == 0 {
			t.Errorf("credential event has no sealed hash: %s %v", e.Data, err)
		}
		sealedBlob = pl.SealedHash
		sourceEventID = e.ID
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if credentialEvents != 1 {
		t.Fatalf("%d credential events, want 1", credentialEvents)
	}
	projected, found, err := c.h.store.LocalCredentialFor(ctx, tenant, claimUser)
	if err != nil || !found || projected.SourceSchema != projections.LocalCredentialGrantSchemaVersion || projected.SourceEventID != sourceEventID {
		t.Fatalf("the projected verifier must name the exact credential event: found=%t schema=%d matches=%t err=%v", found, projected.SourceSchema, projected.SourceEventID == sourceEventID, err)
	}
	aad, err := projections.LocalCredentialSealAAD(tenant, claimUser, projected.SourceSchema, sourceEventID)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := openTenantValue(ctx, c.h.srv.tenantCrypto, c.h.srv.kek, tenant, sealedBlob, aad)
	defer secret.Wipe(plain)
	if err != nil || !bytes.HasPrefix(plain, []byte("$argon2id$")) {
		t.Fatalf("the sealed hash does not open to an Argon2id hash: %v", err)
	}
	needles := [][]byte{[]byte("$argon2id$"), plain, sealedBlob, []byte(base64.StdEncoding.EncodeToString(sealedBlob)),
		[]byte("sealed_hash")}
	lacks := func(where string, data []byte) {
		t.Helper()
		for _, n := range needles {
			if bytes.Contains(data, n) {
				i := bytes.Index(data, n)
				lo, hi := max(0, i-80), min(len(data), i+120)
				t.Fatalf("%s shows credential material (%.12q) near: %s", where, n, data[lo:hi])
			}
		}
	}

	reader := seedServedAPIToken(t, ctx, c.h.store, tenant, "audit-reader@example.invalid", []string{string(authz.AuditRead)})
	for _, path := range []string{
		"/api/v1/audit/events?limit=500",
		"/api/v1/audit/events?type=" + url.QueryEscape(projections.EventLocalCredentialSet),
		"/api/v1/audit/export?format=ndjson",
		"/api/v1/audit/export?format=csv",
	} {
		st, body := c.get(t, path, reader)
		if st != http.StatusOK {
			t.Fatalf("%s = %d %s", path, st, body)
		}
		if !bytes.Contains(body, []byte(projections.EventLocalCredentialSet)) {
			t.Fatalf("%s did not return the credential event at all, so the check proves nothing: %.200s", path, body)
		}
		lacks(path, body)
	}

	// The audit view every feed source and archive segment is built from.
	records, _, err := c.h.srv.audit.SearchWithSeed(ctx, audit.Query{TenantID: tenant})
	if err != nil || len(records) == 0 {
		t.Fatalf("audit records: %d %v", len(records), err)
	}
	raw, _ := json.Marshal(records)
	lacks("the audit service's records", raw)

	// An archive segment, built exactly as the retention worker builds one.
	key, err := jose.GenerateRSASigningKey("credential-archive")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	seedTenantAuditSegment(t, c.h.log, c.h.store, key, c.h.srv.audit, tenant, dir)
	entries, _ := filepath.Glob(filepath.Join(dir, tenant, "*.jws"))
	if len(entries) != 1 {
		t.Fatalf("archive segments: %v", entries)
	}
	segment, _ := os.ReadFile(entries[0])
	parts := strings.Split(string(segment), ".")
	if len(parts) != 3 {
		t.Fatalf("segment is not a compact JWS: %d parts", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !bytes.Contains(payload, []byte(projections.EventLocalCredentialSet)) {
		t.Fatalf("segment payload: %v", err)
	}
	lacks("the archive segment", payload)
}

// A credential written by a data directory from before the sealed schema still
// signs in, and an event of schema 1 projects.
func TestServedSchemaOneCredentialEventStillProjectsAndSignsIn(t *testing.T) {
	c, tenant := claimedLab(t)
	ctx := t.Context()
	hb, err := crypto.HashArgon2id([]byte(otherPass), crypto.Argon2idParams{MemoryKiB: 64, Iterations: 1, Parallelism: 1})
	h := string(hb)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"subject": claimUser, "hash": h, "set_at": c.clock(), "reason": "change", "change_digest": strings.Repeat("b", 64)})
	v1 := events.Event{Type: projections.EventLocalCredentialSet, TenantID: tenant, SchemaVersion: 1, Data: raw}
	// A writer can no longer put a clear hash into the log: ingress refuses schema 1.
	if _, err := c.h.log.Append(events.ContextWithActor(ctx, events.Actor{Subject: claimUser}), v1); err == nil {
		t.Fatal("a schema 1 credential event with a clear hash was admitted to the log")
	}
	// A reader still projects one that an earlier data directory holds.
	if err := projections.New(c.h.store).Apply(ctx, v1); err != nil {
		t.Fatalf("a schema 1 credential event no longer projects: %v", err)
	}
	if st, body, _ := c.login(t, claimUser, otherPass, postOpts{}); st != http.StatusOK {
		t.Fatalf("login with a schema 1 credential = %d %s", st, body)
	}
}

// Rebuilding the read models from the event log recreates a working, sealed credential.
func TestServedRebuildRecreatesASealedWorkingCredential(t *testing.T) {
	c, tenant := claimedLab(t)
	jar := newJar()
	checkRebuild := func(schema int, eventID, pass string) {
		t.Helper()
		if err := projections.New(c.h.store).Rebuild(t.Context(), c.h.log); err != nil {
			t.Fatal(err)
		}
		cred, ok, err := c.h.store.LocalCredentialFor(t.Context(), tenant, claimUser)
		if err != nil || !ok || !cred.ValidSource() || cred.SourceSchema != schema || cred.SourceEventID != eventID {
			t.Fatalf("credential after rebuild: schema=%d want=%d same event=%t valid=%t found=%t error=%v", cred.SourceSchema, schema, cred.SourceEventID == eventID, cred.ValidSource(), ok, err)
		}
		if st, body, _ := c.login(t, claimUser, pass, postOpts{jar: jar}); st != http.StatusOK {
			t.Fatalf("login after rebuild = %d %s", st, body)
		}
	}
	checkRebuild(projections.LocalCredentialGrantSchemaVersion, projections.InstallClaimEventID(tenant), claimPass)
	site, err := url.Parse(c.h.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	headers := map[string]string{"Idempotency-Key": "rebuild-passphrase-change"}
	for _, cookie := range jar.Cookies(site) {
		if cookie.Name == "trstctl_csrf" {
			headers["X-CSRF-Token"] = cookie.Value
		}
	}
	if st, body, _ := c.post(t, "/api/v1/auth/local/passphrase", map[string]string{"current_passphrase": claimPass, "new_passphrase": otherPass}, postOpts{jar: jar, headers: headers}); st != http.StatusOK {
		t.Fatalf("passphrase change = %d %s", st, body)
	}
	checkRebuild(projections.LocalCredentialSetEventBoundSchemaVersion, c.credentialRevision(t, tenant, claimUser), otherPass)
}

// One network's failures delay only that network. The administrator's browser
// (which signed in before and so holds a device cookie) signs in every round
// from a clean network while an attacker keeps failing.
func TestServedAnAttackerCannotLockTheAdministratorOut(t *testing.T) {
	c, _, jar := claimedLabWithDevice(t, claimLabOptions{})
	const attacker, admin = "203.0.113.7", "198.51.100.9"
	adminOpts := postOpts{jar: jar, headers: from(admin).headers}
	for round := 0; round < 8; round++ {
		for i := 0; i < 5; i++ {
			if st, _, _ := c.login(t, claimUser, otherPass, from(attacker)); st != http.StatusUnauthorized {
				t.Fatalf("round %d: the attacker's wrong passphrase = %d, want 401", round, st)
			}
		}
		// The attacker is in backoff: even the right passphrase from its network is refused.
		if st, _, _ := c.login(t, claimUser, claimPass, from(attacker)); st != http.StatusUnauthorized {
			t.Fatalf("round %d: the right passphrase from the failing network = %d, want 401 during its backoff", round, st)
		}
		if st, body, _ := c.login(t, claimUser, claimPass, adminOpts); st != http.StatusOK {
			t.Fatalf("round %d: the administrator's browser = %d %s", round, st, body)
		}
		c.advance(16 * time.Minute)
	}
	// No hard lock: once its backoff and the cookieless window have ended the
	// attacker's own network can sign in.
	c.advance(api.LocalCookielessWindow)
	if st, body, _ := c.login(t, claimUser, claimPass, from(attacker)); st != http.StatusOK {
		t.Fatalf("after the backoff ended = %d %s", st, body)
	}
}

// Unknown names, known names and malformed names do the same hashing work and
// the same database work: an unknown name accumulates a backoff like a known one.
func TestServedLoginDoesTheSameWorkForEveryName(t *testing.T) {
	c, tenant := claimedLab(t)
	// Free failures first, then a backoff, for a name that does not exist.
	for i := 0; i < store.LocalFreeFailures+1; i++ {
		pre := c.dummies.Load()
		if st, _, _ := c.login(t, "nobody.here", claimPass, postOpts{}); st != http.StatusUnauthorized || c.dummies.Load() != pre+1 {
			t.Fatalf("unknown name attempt %d: status %d, stand-in verifies %d", i, st, c.dummies.Load()-pre)
		}
	}
	rows := func(name string) int {
		var n int
		err := c.h.store.WithTenant(t.Context(), tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(t.Context(), `SELECT count(*) FROM local_signin_attempts WHERE scope = 'account_pair' AND starts_with(key, $1)`,
				privacy.SubjectRef(tenant, name)+"|").Scan(&n)
		})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if rows("nobody.here") == 0 {
		t.Fatal("an unknown name left no per-network counter, so it costs different database work than a known one")
	}
	c.login(t, claimUser, otherPass, postOpts{})
	if rows(claimUser) == 0 || rows("someone.else") != 0 {
		t.Fatalf("per-name counters are not keyed by the name: known=%d other=%d", rows(claimUser), rows("someone.else"))
	}
	// A malformed name takes the same path and answers the same body.
	_, b1, _ := c.login(t, "x", claimPass, postOpts{})
	_, b2, _ := c.login(t, "nobody.here", claimPass, postOpts{})
	if string(b1) != string(b2) {
		t.Fatalf("a malformed name answers differently:\n%s\n%s", b1, b2)
	}
}

// Parallel requests of one network at one moment verify the real credential
// once; the others take the stand-in.
func TestServedParallelRequestsVerifyTheRealCredentialOnce(t *testing.T) {
	// The lab hashes in microseconds; the delay stands in for production Argon2id
	// time, so the first request still holds its reservation while the others arrive.
	c := newClaimLabWith(t, claimLabOptions{maxHashes: 16, local: func(l *api.LocalSignInConfig) {
		orig := l.Open
		l.Open = func(ctx context.Context, tenantID string, sealed, aad []byte) ([]byte, error) {
			b, err := orig(ctx, tenantID, sealed, aad)
			time.Sleep(150 * time.Millisecond)
			return b, err
		}
	}})
	if st, body, _ := c.claim(t, c.readLinkSecret(t), claimUser, claimPass, postOpts{}); st != http.StatusOK {
		t.Fatalf("claim = %d %s", st, body)
	}
	const n = 3
	done := make(chan int, n)
	pre := c.dummies.Load()
	for i := 0; i < n; i++ {
		go func() {
			st, body, _ := c.login(t, claimUser, otherPass, from("203.0.113.50"))
			if st != http.StatusUnauthorized {
				t.Logf("status %d: %s", st, body)
			}
			done <- st
		}()
	}
	for i := 0; i < n; i++ {
		if st := <-done; st != http.StatusUnauthorized {
			t.Fatalf("status %d, want 401", st)
		}
	}
	if real := n - int(c.dummies.Load()-pre); real != 1 {
		t.Fatalf("%d of %d parallel wrong passphrases verified the real credential, want 1", real, n)
	}
}

// A flood of failed claims from many networks never blocks the real claim, and
// a throttled network's wrong code still gets 429.
func TestServedClaimFloodNeverBlocksTheRealClaim(t *testing.T) {
	c := newClaimLab(t)
	bad := []byte("ABCDE-FGHJK-MNPQR-STVWX-YZ0123")
	var first int
	for net := 0; net < 15; net++ {
		ip := fmt.Sprintf("203.0.113.%d", 100+net)
		for i := 0; i < 12; i++ {
			st, _, _ := c.claim(t, bad, claimUser, claimPass, from(ip))
			if i == 0 {
				first = st
			}
			if st != http.StatusUnauthorized && st != http.StatusTooManyRequests {
				t.Fatalf("flood %s attempt %d = %d", ip, i, st)
			}
		}
	}
	if first != http.StatusUnauthorized {
		t.Fatalf("a fresh network's first wrong code = %d, want the generic 401", first)
	}
	// A wrong code from a throttled network is 429; the same body for a fresh network is 401.
	if st, _, hdr := c.claim(t, bad, claimUser, claimPass, from("203.0.113.100")); st != http.StatusTooManyRequests || hdr.Get("Retry-After") == "" {
		t.Fatalf("throttled network = %d %v", st, hdr)
	}
	_, a, _ := c.claim(t, bad, claimUser, claimPass, from("192.0.2.200"))
	_, b, _ := c.claim(t, []byte("00000-00000-00000-00000-000000"), claimUser, claimPass, from("192.0.2.201"))
	if string(a) != string(b) {
		t.Fatalf("non-throttled failures differ:\n%s\n%s", a, b)
	}
	// The real code claims, from a flooded network and from a clean one.
	if st, body, _ := c.claim(t, c.readLinkSecret(t), claimUser, claimPass, from("203.0.113.100")); st != http.StatusOK {
		t.Fatalf("the real claim after the flood = %d %s", st, body)
	}
}

// Throttle keys on these routes: an IPv6 /64 is one source, a forwarded address
// counts only from a trusted proxy.
func TestServedClaimThrottleKeysOnIPv6PrefixAndTrustedForwardedFor(t *testing.T) {
	bad := []byte("ABCDE-FGHJK-MNPQR-STVWX-YZ0123")
	t.Run("IPv6 /64", func(t *testing.T) {
		c := newClaimLab(t)
		for i := 0; i < 10; i++ {
			c.claim(t, bad, claimUser, claimPass, from(fmt.Sprintf("2001:db8:1:2::%x", i+1)))
		}
		if st, _, _ := c.claim(t, bad, claimUser, claimPass, from("2001:db8:1:2:ffff::9")); st != http.StatusTooManyRequests {
			t.Fatalf("another address of the same /64 = %d, want 429", st)
		}
		if st, _, _ := c.claim(t, bad, claimUser, claimPass, from("2001:db8:1:3::1")); st != http.StatusUnauthorized {
			t.Fatalf("another /64 = %d, want 401", st)
		}
	})
	t.Run("forwarded address from an untrusted peer is ignored", func(t *testing.T) {
		c := newClaimLabWith(t, claimLabOptions{untrustedProxy: true})
		for i := 0; i < 10; i++ {
			c.claim(t, bad, claimUser, claimPass, from(fmt.Sprintf("203.0.113.%d", i+1)))
		}
		// Every request came from the one real peer, whatever it claimed to be.
		if st, _, _ := c.claim(t, bad, claimUser, claimPass, from("198.51.100.1")); st != http.StatusTooManyRequests {
			t.Fatalf("a spoofed forwarded address escaped the throttle: %d", st)
		}
	})
	t.Run("login keys the same way", func(t *testing.T) {
		c, _ := claimedLab(t)
		for i := 0; i < 30; i++ {
			c.login(t, "nobody.here", claimPass, from(fmt.Sprintf("2001:db8:9:9::%x", i+1)))
		}
		if st, _, _ := c.login(t, claimUser, claimPass, from("2001:db8:9:9:aaaa::1")); st != http.StatusTooManyRequests {
			t.Fatalf("a /64 over its sign-in budget = %d, want 429", st)
		}
		if st, body, _ := c.login(t, claimUser, claimPass, from("2001:db8:9:a::1")); st != http.StatusOK {
			t.Fatalf("another /64 = %d %s", st, body)
		}
	})
}

// An install with no local credential answers 401 at once, with no hashing, and
// the route is bounded by the special-route limiter.
func TestServedLoginWithNoCredentialDoesNoHashingAndIsBounded(t *testing.T) {
	c := newClaimLabWith(t, claimLabOptions{limits: &api.SpecialRouteAbuseLimits{PerSource: 6}})
	// Unclaimed: no credential anywhere.
	var last int
	for i := 0; i < 12; i++ {
		last, _, _ = c.login(t, claimUser, claimPass, postOpts{})
		if last == http.StatusTooManyRequests {
			break
		}
		if last != http.StatusUnauthorized {
			t.Fatalf("attempt %d = %d, want the generic 401", i, last)
		}
	}
	if last != http.StatusTooManyRequests {
		t.Fatal("the no-credential route was not bounded by the special-route limiter")
	}
	if n := c.dummies.Load(); n != 0 {
		t.Fatalf("%d stand-in hashes ran on an install with no credential, want 0", n)
	}
}

// With one hashing slot, every handler path returns it.
func TestServedHashingSlotIsReleasedOnEveryHandlerPath(t *testing.T) {
	c := newClaimLabWith(t, claimLabOptions{maxHashes: 1})
	ok := func(where string) {
		t.Helper()
		if st, body, _ := c.post(t, "/auth/local/login", map[string]string{"username": claimUser, "passphrase": claimPass}, from("198.51.100.1")); st == http.StatusTooManyRequests {
			t.Fatalf("after %s the single hashing slot was never released: %s", where, body)
		}
	}
	code := c.readLinkSecret(t)
	// Claim paths: wrong code, bad passphrase, then the real claim.
	c.claim(t, []byte("ABCDE-FGHJK-MNPQR-STVWX-YZ0123"), claimUser, claimPass, postOpts{})
	ok("a wrong claim code")
	c.claim(t, code, claimUser, "short", postOpts{})
	ok("a refused passphrase")
	if st, body, _ := c.claim(t, code, claimUser, claimPass, postOpts{}); st != http.StatusOK {
		t.Fatalf("claim = %d %s", st, body)
	}
	// Login paths: unknown, malformed, wrong, right, in backoff.
	for _, tc := range []struct{ user, pass, where string }{
		{"nobody.here", claimPass, "an unknown name"}, {"x", claimPass, "a malformed name"},
		{claimUser, otherPass, "a wrong passphrase"}, {claimUser, otherPass, "a second wrong passphrase"},
		{claimUser, otherPass, "a failure into backoff"}, {claimUser, claimPass, "a right passphrase in backoff"},
	} {
		c.login(t, tc.user, tc.pass, from("203.0.113.9"))
		ok(tc.where)
	}
	if st, body, _ := c.login(t, claimUser, claimPass, from("198.51.100.1")); st != http.StatusOK {
		t.Fatalf("a clean sign-in = %d %s", st, body)
	}
	ok("a successful sign-in")
}

// With a second tenant registered, the administrator keeps signing in to the
// tenant that owns the credential, and nothing crosses tenants.
func TestServedSecondTenantNeverChangesOrCrossesLocalSignIn(t *testing.T) {
	c, tenant := claimedLab(t)
	other := "c0590000-0000-4000-8000-000000000002"
	registerServerTestTenant(t, c.h.store, c.h.log, other, "second tenant")
	jar := newJar()
	if st, body, _ := c.login(t, claimUser, claimPass, postOpts{jar: jar}); st != http.StatusOK {
		t.Fatalf("login with a second tenant present = %d %s", st, body)
	}
	if st, me := c.me(t, jar); st != http.StatusOK || me["subject"] != claimUser {
		t.Fatalf("the session is not the administrator's: %d %v", st, me)
	}
	_ = tenant
	// A member of the second tenant with the same name has no credential there.
	if _, ok, _ := c.h.store.LocalCredentialFor(t.Context(), other, claimUser); ok {
		t.Fatal("the credential is visible in the second tenant")
	}
	// The installation is claimed and has no sole tenant, so no code can claim it: every
	// attempt is answered like a wrong code.
	if st, _, _ := c.claim(t, []byte("ABCDE-FGHJK-MNPQR-STVWX-YZ0123"), "someone.else", claimPass, postOpts{}); st != http.StatusUnauthorized {
		t.Fatalf("claim with two tenants = %d, want 401", st)
	}
}

// A member record that exists decides the roles of a local session, including none.
func TestServedLocalSessionLosesAccessWhenTheMemberRecordNamesNoRole(t *testing.T) {
	c, tenant := claimedLab(t)
	jar := newJar()
	if st, body, _ := c.login(t, claimUser, claimPass, postOpts{jar: jar}); st != http.StatusOK {
		t.Fatalf("login = %d %s", st, body)
	}
	if st := servedSessionGetF263(t, c.h.ts.URL, jar, "/api/v1/audit/events?limit=1"); st != http.StatusOK {
		t.Fatalf("an administrator's session cannot read audit: %d", st)
	}
	adminTok := seedServedAPIToken(t, t.Context(), c.h.store, tenant, "people-admin", []string{"*"})
	// Another administrator must remain before the first one can lose every role.
	upsertMember(t, c.h.ts, adminTok, "second.admin", []string{"admin"})
	upsertMember(t, c.h.ts, adminTok, claimUser, []string{})
	if st := servedSessionGetF263(t, c.h.ts.URL, jar, "/api/v1/audit/events?limit=1"); st != http.StatusForbidden && st != http.StatusUnauthorized {
		t.Fatalf("a local session whose member record names no role still reads audit: %d", st)
	}
}

// A retry of a passphrase change with the same Idempotency-Key, after the first
// attempt committed the credential but could not revoke, still revokes.
func TestServedPassphraseChangeRetryStillRevokesSessions(t *testing.T) {
	c, tenant := claimedLab(t)
	other, mine := newJar(), newJar()
	if st, body, _ := c.login(t, claimUser, claimPass, postOpts{jar: other}); st != http.StatusOK {
		t.Fatalf("login = %d %s", st, body)
	}
	if st, body, _ := c.login(t, claimUser, claimPass, postOpts{jar: mine}); st != http.StatusOK {
		t.Fatalf("login = %d %s", st, body)
	}
	const key = "change-retry-key"
	// The first attempt committed the new credential and then died before it
	// revoked anything: stage exactly that state.
	c.stageLegacyCredential(t, tenant, claimUser, otherPass, api.LocalChangeDigest(key, claimUser), c.clock())
	if st, _ := c.me(t, other); st != http.StatusOK {
		t.Fatalf("the other session should still be live before the retry: %d", st)
	}
	b, _ := json.Marshal(map[string]string{"current_passphrase": claimPass, "new_passphrase": otherPass})
	r, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, c.h.ts.URL+"/api/v1/auth/local/passphrase", bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", key)
	r.Header.Set("Origin", c.h.ts.URL)
	u, _ := url.Parse(c.h.ts.URL)
	for _, ck := range mine.Cookies(u) {
		r.AddCookie(ck)
		if ck.Name == "trstctl_csrf" {
			r.Header.Set("X-CSRF-Token", ck.Value)
		}
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the retried change = %d, want 200", resp.StatusCode)
	}
	if st, _ := c.me(t, other); st == http.StatusOK {
		t.Fatal("a retried passphrase change returned without revoking the account's other sessions")
	}
}

// The host-issued reset: issue (as the command does), use once, expire, revoke sessions.
func TestServedLocalResetLinkSingleUseExpiryAndSessionRevocation(t *testing.T) {
	c, tenant := claimedLab(t)
	ctx := t.Context()
	signedIn := newJar()
	if st, body, _ := c.login(t, claimUser, claimPass, postOpts{jar: signedIn}); st != http.StatusOK {
		t.Fatalf("login = %d %s", st, body)
	}
	// Lock the administrator's own network first: the reset clears the counters.
	for i := 0; i < 6; i++ {
		c.login(t, claimUser, otherPass, from("198.51.100.3"))
	}
	issue := func() []byte {
		t.Helper()
		canonical, err := firstrun.GenerateSecret()
		if err != nil {
			t.Fatal(err)
		}
		now := c.clock()
		if err := c.h.store.ClearLocalAccountState(ctx, tenant, privacy.SubjectRef(tenant, claimUser)); err != nil {
			t.Fatal(err)
		}
		if err := c.h.srv.orch.IssueLocalReset(ctx, tenant, claimUser, "10000000-0000-4000-8000-00000000000"+fmt.Sprint(c.idemNext.Add(1)%9), firstrun.Hash(canonical), now, now.Add(60*time.Minute)); err != nil {
			t.Fatal(err)
		}
		return canonical
	}
	reset := func(code []byte, pass string) (int, []byte) {
		st, b, _ := c.post(t, "/auth/local/reset", map[string]string{"code": string(code), "username": claimUser, "passphrase": pass}, from("198.51.100.3"))
		return st, b
	}
	code := issue()
	// Wrong code and wrong user: the generic 401.
	if st, _ := reset([]byte("ABCDE-FGHJK-MNPQR-STVWX-YZ0123"), otherPass); st != http.StatusUnauthorized {
		t.Fatalf("wrong reset code = %d", st)
	}
	if st, b := reset(code, otherPass); st != http.StatusOK {
		t.Fatalf("reset = %d %s", st, b)
	}
	// Single use.
	if st, _ := reset(code, "yet another long passphrase"); st != http.StatusUnauthorized {
		t.Fatalf("a used reset link worked again: %d", st)
	}
	// Sessions are revoked; the new passphrase signs in; the old one does not.
	if st, _ := c.me(t, signedIn); st == http.StatusOK {
		t.Fatal("a reset did not revoke the account's sessions")
	}
	if st, _, _ := c.login(t, claimUser, claimPass, from("198.51.100.3")); st != http.StatusUnauthorized {
		t.Fatal("the old passphrase still signs in")
	}
	if st, body, _ := c.login(t, claimUser, otherPass, from("198.51.100.3")); st != http.StatusOK {
		t.Fatalf("the new passphrase = %d %s", st, body)
	}
	// Expiry.
	expired := issue()
	c.advance(61 * time.Minute)
	if st, _ := reset(expired, claimPass); st != http.StatusUnauthorized {
		t.Fatalf("an expired reset link worked: %d", st)
	}
	// A link issued for one account does not reset another's passphrase (see
	// TestServedResetLinkIsForOneAccountAndWorksOnceUnderConcurrency for the assertion).
	c.advance(time.Second)
	// Evidence: the issue event names the local-recovery actor, holds a hash only,
	// and the code appears nowhere in the log.
	var issued, consumed int
	plain := strings.ReplaceAll(string(code), "-", "")
	if err := c.h.log.Replay(ctx, 0, func(e events.Event) error {
		switch e.Type {
		case projections.EventLocalResetIssued:
			issued++
			if e.Actor == nil || e.Actor.Subject != eventspec.LocalRecoveryActor {
				t.Errorf("reset issued by %+v, want %s", e.Actor, eventspec.LocalRecoveryActor)
			}
		case projections.EventLocalResetConsumed:
			consumed++
		}
		if bytes.Contains(e.Data, []byte(plain)) || bytes.Contains(e.Data, code) {
			t.Errorf("event %s carries the reset code", e.Type)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if issued != 2 || consumed != 1 {
		t.Fatalf("issued=%d consumed=%d, want 2 and 1", issued, consumed)
	}
	if strings.Contains(c.logs.String(), plain) {
		t.Fatal("a log line carries the reset code")
	}
}

// The reset command's secret is stored as a hash, one live at a time, 60 minutes.
func TestServedLocalResetSecretIsHashOnlyAndSupersedes(t *testing.T) {
	c, tenant := claimedLab(t)
	ctx := t.Context()
	now := c.clock()
	one, _ := firstrun.GenerateSecret()
	two, _ := firstrun.GenerateSecret()
	if err := c.h.srv.orch.IssueLocalReset(ctx, tenant, claimUser, "20000000-0000-4000-8000-000000000001", firstrun.Hash(one), now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := c.h.srv.orch.IssueLocalReset(ctx, tenant, claimUser, "20000000-0000-4000-8000-000000000002", firstrun.Hash(two), now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	active, found, err := c.h.store.ActiveLocalResetSecret(ctx, tenant)
	if err != nil || !found || active.Hash != firstrun.Hash(two) || strings.Contains(active.Hash, string(two)) {
		t.Fatalf("active reset secret = %+v %v %v", active, found, err)
	}
	if st, _, _ := c.post(t, "/auth/local/reset", map[string]string{"code": string(one), "username": claimUser, "passphrase": otherPass}, postOpts{}); st != http.StatusUnauthorized {
		t.Fatalf("a superseded reset link worked: %d", st)
	}
	// The setup secret's own record is untouched by reset secrets.
	if _, has, _ := c.h.store.ActiveSetupSecret(ctx, tenant); has {
		t.Fatal("a reset secret appeared as a setup secret")
	}
}

// setup.claim_loopback_only: a non-loopback client cannot claim; a loopback one can.
func TestServedClaimLoopbackOnly(t *testing.T) {
	c := newClaimLabWith(t, claimLabOptions{local: func(l *api.LocalSignInConfig) { l.ClaimLoopbackOnly = true }})
	code := c.readLinkSecret(t)
	if st, _, _ := c.claim(t, code, claimUser, claimPass, from("203.0.113.9")); st != http.StatusForbidden {
		t.Fatalf("a remote claim with claim_loopback_only = %d, want 403", st)
	}
	// A forwarded header is never believed, even one that names loopback.
	if st, _, _ := c.claim(t, code, claimUser, claimPass, from("127.0.0.1")); st != http.StatusForbidden {
		t.Fatalf("a claim whose X-Forwarded-For names loopback = %d, want 403", st)
	}
	if st, body, _ := c.claim(t, code, claimUser, claimPass, postOpts{}); st != http.StatusOK {
		t.Fatalf("a loopback claim = %d %s", st, body)
	}
}

// DNS rebinding and server.public_origin on the two public POSTs.
func TestServedPreSessionHostChecks(t *testing.T) {
	t.Run("plain HTTP accepts only a loopback Host", func(t *testing.T) {
		c := newClaimLab(t)
		code := c.readLinkSecret(t)
		rebound := map[string]string{"Host": "evil.example:8443", "Origin": "http://evil.example:8443"}
		if st, _, _ := c.claim(t, code, claimUser, claimPass, postOpts{headers: rebound}); st != http.StatusForbidden {
			t.Fatalf("a rebound Host claim = %d, want 403", st)
		}
		if st, _, _ := c.login(t, claimUser, claimPass, postOpts{headers: rebound}); st != http.StatusForbidden {
			t.Fatalf("a rebound Host login = %d, want 403", st)
		}
		if st, body, _ := c.claim(t, code, claimUser, claimPass, postOpts{}); st != http.StatusOK {
			t.Fatalf("the loopback claim = %d %s", st, body)
		}
	})
	t.Run("public origin", func(t *testing.T) {
		c := newClaimLabWith(t, claimLabOptions{local: func(l *api.LocalSignInConfig) { l.PublicOrigin = "http://trstctl.test:8443" }})
		code := c.readLinkSecret(t)
		// The loopback Host is now refused: only the public origin is accepted.
		if st, _, _ := c.claim(t, code, claimUser, claimPass, postOpts{}); st != http.StatusForbidden {
			t.Fatalf("the loopback Host with a public origin set = %d, want 403", st)
		}
		good := map[string]string{"Host": "trstctl.test:8443", "Origin": "http://trstctl.test:8443"}
		if st, _, _ := c.claim(t, code, claimUser, claimPass, postOpts{headers: map[string]string{"Host": "trstctl.test:8443", "Origin": "http://evil.example"}}); st != http.StatusForbidden {
			t.Fatalf("a wrong Origin = %d, want 403", st)
		}
		if st, body, _ := c.claim(t, code, claimUser, claimPass, postOpts{headers: good}); st != http.StatusOK {
			t.Fatalf("the public origin claim = %d %s", st, body)
		}
	})
}

// A container's pseudo-terminal is a log sink: the link goes to the file, not to stderr.
func TestFirstRunInAContainerWithATerminalWritesTheFileUnlessAlways(t *testing.T) {
	pod, err := config.Load(func(name string) string {
		if name == "KUBERNETES_SERVICE_HOST" {
			return "10.96.0.1"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, printLink string
		kubernetes      bool
		wantPrinted     bool
	}{
		{"auto", "auto", false, false},
		{"always", "always", false, true},
		{"pod auto", "auto", true, false},
		{"pod always", "always", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lab := newFirstRunLab(t, func(s *FirstRunSettings) {
				s.IsTerminal = func() bool { return true }
				s.InContainer = func() bool { return !tc.kubernetes }
				s.Setup.KubernetesPod = tc.kubernetes && pod.Setup.KubernetesPod
				s.Setup.PrintLink = tc.printLink
			})
			if err := lab.runner().Run(t.Context()); err != nil {
				t.Fatal(err)
			}
			if printed := strings.Contains(lab.stderr.String(), "/setup#code="); printed != tc.wantPrinted {
				t.Fatalf("printed=%v, want %v", printed, tc.wantPrinted)
			}
			if _, err := os.Stat(lab.link); err != nil {
				t.Fatalf("no link file in a container: %v", err)
			}
		})
	}
}

// After a claim, a restart's pass must not rewrite the link file: it ends as the claimed marker.
func TestFirstRunAfterAClaimLeavesTheClaimedMarkerNotALink(t *testing.T) {
	c, _ := claimedLab(t)
	if err := c.runner().Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(c.link); err == nil {
		t.Fatal("a restart after the claim left a setup link file")
	}
	if !firstrun.IsMarkedClaimed(c.link) {
		t.Fatal("the claimed marker is missing")
	}
}
