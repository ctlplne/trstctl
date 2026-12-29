// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

// A person whose entry is deleted from the directory loses their session when
// the directory is asked again.
func TestServedLDAPPersonRemovedFromTheDirectoryIsSignedOut(t *testing.T) {
	if testing.Short() {
		t.Skip("starts an embedded PostgreSQL and an OpenLDAP container; skipped in -short")
	}
	ctx := context.Background()
	const tenantID = "33333333-3333-3333-3333-333333333840"
	dsn := serverTestPostgresDSN(t)
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(st.Close)
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	resetServerTestStore(t, st)

	ldapURL := startOpenLDAPContainer(t)
	bindPasswordFile := filepath.Join(t.TempDir(), "ldap-bind.secret")
	if err := os.WriteFile(bindPasswordFile, []byte("admin-password"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := buildLDAPServer(t, ctx, dsn, tenantID, config.LDAP{
		Enabled: true, URL: ldapURL, UserDNTemplate: "uid={username},ou=people,dc=example,dc=org",
		BindDN: "cn=admin,dc=example,dc=org", BindPasswordFile: bindPasswordFile,
		GroupSearchBaseDN: "ou=groups,dc=example,dc=org", GroupFilter: "(member={user_dn})", GroupNameAttribute: "cn",
		SessionSecretFile: filepath.Join(t.TempDir(), "ldap-session.secret"), SessionTTL: "1h", LoginRedirect: "/",
		TenantMappings: []config.TenantMapping{{Group: "trstctl-admins", TenantID: tenantID, Roles: []string{"admin"}}},
	})
	defer func() { _ = srv.Shutdown(context.Background()) }()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	baseURL := "http://" + ln.Addr().String()
	httpSrv := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = httpSrv.Serve(ln) }()
	defer func() { _ = httpSrv.Close() }()

	jar, _ := cookiejar.New(nil)
	resp, err := noFollowClient(jar).Post(baseURL+"/auth/ldap/login", "application/json",
		bytes.NewReader([]byte(`{"username":"alice","password":"alice-password"}`)))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("sign-in = %d", resp.StatusCode)
	}
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	ask := func() (int, string) {
		if _, err := conn.Exec(ctx, `UPDATE sign_in_tokens SET next_ask_at = now() - interval '1 second'`); err != nil {
			t.Fatal(err)
		}
		if err := srv.AskDueSignInsOnce(ctx); err != nil {
			t.Fatal(err)
		}
		resp, err := (&http.Client{Jar: jar}).Get(baseURL + "/auth/me")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	if code, body := ask(); code != http.StatusOK || !strings.Contains(body, `"admin"`) {
		t.Fatalf("asked while the person is there = %d %s", code, body)
	}
	ldapDelete := exec.Command("docker", "exec", openLDAPContainerName(t), "ldapdelete", "-x", "-H", "ldap://127.0.0.1", // #nosec G204 -- fixed tool in the fixture this test started (CWE-78)
		"-D", "cn=admin,dc=example,dc=org", "-w", "admin-password", "uid=alice,ou=people,dc=example,dc=org")
	if out, err := ldapDelete.CombinedOutput(); err != nil {
		t.Fatalf("delete the entry: %v %s", err, out)
	}
	if code, body := ask(); code != http.StatusUnauthorized || !strings.Contains(body, "ended your access") {
		t.Fatalf("after the entry is deleted = %d %s", code, body)
	}
}
