// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/accessgateway"
	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/pgsignin"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/objectstore/s3test"
)

// gatewayFixture is a served control plane with a running access gateway, an
// sshd target that trusts the tenant SSH CA (bound to the gateway, host keys
// pinned), an embedded PostgreSQL target bound to the same gateway (and, when
// asked, a Redis target in a container), recording storage, and the tokens
// the proofs act with.
type gatewayFixture struct {
	t           *testing.T
	ctx         context.Context
	h           *roleHarness
	gw          *accessgateway.Gateway
	gatewayAddr string
	gatewayLog  *lockedBuffer
	sshd        pamSSHD
	objects     *s3test.Server
	// versioned is the archive store when opts.versionedObjects keeps
	// versions, as a bucket with S3 versioning or Object Lock does.
	versioned *s3test.VersionedStore
	// redisID, mysqlID and mongoID are the Redis, MySQL and MongoDB targets'
	// containers, which also carry the stock clients the proofs use;
	// clickhouse is the ClickHouse target (curl on this host is its client).
	redisID, mysqlID, mongoID string
	clickhouse                pamClickHouse
	auditKey                  *jose.SigningKey
	api                       *httptest.Server
	dir                       string
	// requester opens sessions; operator registers targets and terminates;
	// auditor reads and exports recordings.
	requester, reviewerOne, reviewerTwo, operator, auditor string
	// pgAdminDSN reaches the fixture's PostgreSQL as its administrator.
	pgAdminDSN string
	// vaultDSN is the vaulted account's starting DSN (opts.vaulted).
	vaultDSN string
	// mysqlVaultDSN is the vaulted MySQL account's starting DSN
	// (opts.mysqlVaulted).
	mysqlVaultDSN string
}

type gatewayFixtureOptions struct {
	// personalOIDC opts only the PostgreSQL fixture into interactive requests.
	personalOIDC *config.OIDC
	// unrecorded selects the real unrecorded gateway path before expiry starts.
	// Changing pam.recordings after that worker starts races its idle-seal sweep.
	unrecorded bool
	// clock is installed before the expiry worker starts. Tests that need to
	// advance it use an atomic value inside this stable function.
	clock func() time.Time
	// commandRules advertises the real current gateway executor and enables its versioned job kind.
	commandRules bool
	// duplicateWindow shortens only this fixture's broker deduplication window.
	duplicateWindow    time.Duration
	recordingRetention time.Duration
	// versionedObjects keeps the archive's object versions (A206L2-L1): a
	// plain delete only adds a delete marker, as on a versioned bucket.
	versionedObjects bool
	// redis adds the Redis target "redis-gw" (A256), bound to the gateway.
	redis bool
	// redisPlaintext uses a disposable legacy provider only for fail-closed
	// gateway admission tests; ordinary Redis gateway fixtures use TLS.
	redisPlaintext bool
	// mysqlVaulted (A261-L3) also seeds a vaulted MySQL account and adds the
	// provider "pam-mysql-vault" that rotates it; mysqlVaultDSN is its
	// starting DSN. It starts the MySQL target as mysqlNote does.
	mysqlVaulted bool
	// mysqlNote adds the MySQL target "mysql-gw" (A256), bound to the
	// gateway, its app.notes table holding this note.
	mysqlNote string
	// mongoNote adds the MongoDB target "mongo-gw" (A256), bound to the
	// gateway, its orders.notes collection holding this note.
	mongoNote string
	// clickhouseNote adds the ClickHouse target "clickhouse-gw" (A256),
	// bound to the gateway, its lab.notes table holding this note.
	clickhouseNote string
	// kubernetes adds the Kubernetes target "k8s-gw" (A256), bound to the
	// gateway, served by this provider ("pam-k8s-provider", role operator).
	kubernetes DynamicSecretProviderRegistry
	// snowflake adds the existing key-pair provider as a gateway-only SQL API target.
	snowflake DynamicSecretProviderRegistry
	aws       DynamicSecretProviderRegistry
	gcp       DynamicSecretProviderRegistry
	azure     DynamicSecretProviderRegistry
	// vaulted (A261) serves the secrets API and adds the provider
	// "pam-pg-vault", whose role db/orders rotates the PostgreSQL accounts
	// orders_app_a and orders_app_b as a static credential; vaultDSN is
	// orders_app_a's starting DSN.
	vaulted bool
	// agentBroker serves the AI agent broker, so a test can issue an agent
	// identity and revoke it in one call (A257).
	agentBroker bool
	// maxTTL raises the broker's session cap (a Kubernetes token lives at
	// least ten minutes); zero keeps three minutes.
	maxTTL time.Duration
	// notificationChannels are the deployment's alert channels (A275).
	notificationChannels []notify.Notifier
	// autoApprovalAlone lets a matching automatic approval rule approve a
	// request by itself (CR-001, pam.auto_approval_alone).
	autoApprovalAlone bool
}

func startGatewayFixture(t *testing.T, opts gatewayFixtureOptions) *gatewayFixture {
	t.Helper()
	if testing.Short() {
		t.Skip("container acceptance test")
	}
	for _, tool := range []string{"ssh", "sftp"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("the stock %s client is required: %v", tool, err)
		}
	}
	pgDSN, stopPG := startPAMPostgres(t)
	t.Cleanup(stopPG)
	seedPAMPostgresTable(t, pgDSN, opts.commandRules)
	adminDSNRef := pamPostgresAdminFileRef(t, pgDSN)
	f := &gatewayFixture{t: t, objects: s3test.NewServer(t), gatewayLog: &lockedBuffer{}, dir: t.TempDir(), pgAdminDSN: pgDSN}
	if opts.vaulted {
		_, f.vaultDSN = provisionTwoUserTarget(t, pgDSN)
		// A stored credential names no local CA file path (the gateway and the
		// provider hold the CA); direct clients add it with vaultClientDSN.
		vaultURL, err := url.Parse(f.vaultDSN)
		if err != nil {
			t.Fatal(err)
		}
		query := vaultURL.Query()
		query.Del("sslrootcert")
		vaultURL.RawQuery = query.Encode()
		f.vaultDSN = vaultURL.String()
	}
	pgURL, err := url.Parse(pgDSN)
	if err != nil || pgURL.Query().Get("sslrootcert") == "" {
		t.Fatalf("fixture PostgreSQL trust: %v", err)
	}
	pgCARoot := filepath.Dir(pgURL.Query().Get("sslrootcert"))
	var redisProviders, mysqlProviders, mongoProviders, clickhouseProviders DynamicSecretProviderRegistry
	if opts.redis {
		if opts.redisPlaintext {
			f.redisID, redisProviders = startPAMRedisPlaintext(t)
		} else {
			f.redisID, redisProviders = startPAMRedis(t)
		}
	}
	if opts.mysqlVaulted && opts.mysqlNote == "" {
		opts.mysqlNote = "a261-mysql-vault"
	}
	if opts.mysqlNote != "" {
		f.mysqlID, f.mysqlVaultDSN, mysqlProviders = startPAMMySQLWithVault(t, opts.mysqlNote, opts.mysqlVaulted)
	}
	if opts.mongoNote != "" {
		f.mongoID, mongoProviders = startPAMMongo(t, opts.mongoNote)
	}
	if opts.clickhouseNote != "" {
		f.clickhouse, clickhouseProviders = startPAMClickHouse(t, opts.clickhouseNote)
	}
	if f.auditKey, err = jose.GenerateRSASigningKey("audit-export"); err != nil {
		t.Fatal(err)
	}
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.gatewayAddr = raw.Addr().String()
	gatewayID := agentRowID(servedTestTenant, "role-agent")
	var eventOptions []events.OpenOption
	if opts.duplicateWindow > 0 {
		eventOptions = append(eventOptions, events.WithDuplicateWindowForTesting(opts.duplicateWindow))
	}
	kinds := []string{relay.KindAccessGatewaySession}
	if opts.commandRules {
		kinds = append(kinds, relay.KindAccessGatewayRulesSession, relay.KindAccessGatewaySSHRulesSession, relay.KindAccessGatewayMySQLRulesSession, relay.KindAccessGatewayRedisRulesSession, relay.KindAccessGatewayMongoRulesSession, relay.KindAccessGatewayClickHouseRulesSession)
	}
	f.h = newRoleHarnessWithEventOptions(t, []string{mtls.AgentRoleGateway}, kinds, eventOptions, func(d *Deps) {
		if opts.notificationChannels != nil {
			d.NotificationChannels = opts.notificationChannels
		}
		d.Protocols.SSH = config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant}
		// A registered SSH target answers to protocols.ssh_user_principals (C0071).
		d.Protocols.SSHUserPrincipals = []string{"alice"}
		wirePAMPostgresProvider(d, adminDSNRef, time.Minute)
		if opts.mysqlVaulted {
			d.EnableSecretsAPI = true
		}
		if opts.vaulted {
			d.EnableSecretsAPI = true
			vault := config.DynamicSecretProviderConfig{TenantID: servedTestTenant, ID: "pam-pg-vault", Type: "postgresql",
				AdminDSNRef: adminDSNRef, Database: "postgres", Schema: "app", UsernamePrefix: "trstctl", AllowedRoles: []string{twoUserRole},
				MaxTTL: time.Hour.String(), AllowStaticRotation: true, DatabaseCAFileRoot: pgCARoot,
				RotationAccounts: map[string][]string{twoUserRole: {twoUserAccountA, twoUserAccountB}}}
			d.TenantDynamicSecretProviders[servedTestTenant] = append(d.TenantDynamicSecretProviders[servedTestTenant],
				newConfiguredDynamicProvider(vault, map[string]bool{twoUserRole: true}, time.Hour,
					integrationCredentialResolver{store: d.Store, kek: d.KEK, crypto: d.TenantCrypto}, nil))
		}
		var databaseTargets []PAMDatabaseTarget
		if opts.redis {
			d.TenantDynamicSecretProviders[servedTestTenant] = append(d.TenantDynamicSecretProviders[servedTestTenant], redisProviders.ForTenant(servedTestTenant)...)
			databaseTargets = append(databaseTargets, PAMDatabaseTarget{TargetType: "redis", TenantID: servedTestTenant, ID: "redis-gw", ProviderID: "pam-redis-provider",
				AllowedRoles: []string{"redis-writer"}, GatewayAgentID: gatewayID, GatewayAddress: f.gatewayAddr})
		}
		if opts.mysqlNote != "" {
			d.TenantDynamicSecretProviders[servedTestTenant] = append(d.TenantDynamicSecretProviders[servedTestTenant], mysqlProviders.ForTenant(servedTestTenant)...)
			databaseTargets = append(databaseTargets, PAMDatabaseTarget{TargetType: "mysql", TenantID: servedTestTenant, ID: "mysql-gw", ProviderID: "pam-mysql-provider",
				AllowedRoles: []string{"mysql-reader"}, GatewayAgentID: gatewayID, GatewayAddress: f.gatewayAddr})
		}
		if opts.mongoNote != "" {
			d.TenantDynamicSecretProviders[servedTestTenant] = append(d.TenantDynamicSecretProviders[servedTestTenant], mongoProviders.ForTenant(servedTestTenant)...)
			databaseTargets = append(databaseTargets, PAMDatabaseTarget{TargetType: "mongodb", TenantID: servedTestTenant, ID: "mongo-gw", ProviderID: "pam-mongo-provider",
				AllowedRoles: []string{"mongo-reader"}, GatewayAgentID: gatewayID, GatewayAddress: f.gatewayAddr})
		}
		if opts.azure != nil {
			d.TenantDynamicSecretProviders[servedTestTenant] = append(d.TenantDynamicSecretProviders[servedTestTenant], opts.azure.ForTenant(servedTestTenant)...)
			databaseTargets = append(databaseTargets, PAMDatabaseTarget{TenantID: servedTestTenant, ID: "azure-gw", TargetType: "azure", ProviderID: "pam-azure-provider", AllowedRoles: []string{"reader"}, GatewayAgentID: gatewayID, GatewayAddress: f.gatewayAddr})
		}

		if opts.gcp != nil {
			d.TenantDynamicSecretProviders[servedTestTenant] = append(d.TenantDynamicSecretProviders[servedTestTenant], opts.gcp.ForTenant(servedTestTenant)...)
			databaseTargets = append(databaseTargets, PAMDatabaseTarget{TargetType: "gcp", TenantID: servedTestTenant, ID: "gcp-gw", ProviderID: "pam-gcp-provider", AllowedRoles: []string{"reader"}, GatewayAgentID: gatewayID, GatewayAddress: f.gatewayAddr})
		}
		if opts.aws != nil {
			d.TenantDynamicSecretProviders[servedTestTenant] = append(d.TenantDynamicSecretProviders[servedTestTenant], opts.aws.ForTenant(servedTestTenant)...)
			databaseTargets = append(databaseTargets, PAMDatabaseTarget{TargetType: "aws", TenantID: servedTestTenant, ID: "aws-gw", ProviderID: "pam-aws-provider", AllowedRoles: []string{"reader"}, GatewayAgentID: gatewayID, GatewayAddress: f.gatewayAddr})
		}
		if opts.snowflake != nil {
			d.TenantDynamicSecretProviders[servedTestTenant] = append(d.TenantDynamicSecretProviders[servedTestTenant], opts.snowflake.ForTenant(servedTestTenant)...)
			databaseTargets = append(databaseTargets, PAMDatabaseTarget{TargetType: "snowflake", TenantID: servedTestTenant, ID: "snowflake-gw", ProviderID: "pam-snowflake-provider", AllowedRoles: []string{"analyst"}, GatewayAgentID: gatewayID, GatewayAddress: f.gatewayAddr})
		}
		if opts.kubernetes != nil {
			d.TenantDynamicSecretProviders[servedTestTenant] = append(d.TenantDynamicSecretProviders[servedTestTenant], opts.kubernetes.ForTenant(servedTestTenant)...)
			databaseTargets = append(databaseTargets, PAMDatabaseTarget{TargetType: "kubernetes", TenantID: servedTestTenant, ID: "k8s-gw", ProviderID: "pam-k8s-provider",
				AllowedRoles: []string{"operator"}, GatewayAgentID: gatewayID, GatewayAddress: f.gatewayAddr})
		}
		if opts.clickhouseNote != "" {
			d.TenantDynamicSecretProviders[servedTestTenant] = append(d.TenantDynamicSecretProviders[servedTestTenant], clickhouseProviders.ForTenant(servedTestTenant)...)
			databaseTargets = append(databaseTargets, PAMDatabaseTarget{TargetType: "clickhouse", TenantID: servedTestTenant, ID: "clickhouse-gw", ProviderID: "pam-clickhouse-provider",
				AllowedRoles: []string{"reader"}, GatewayAgentID: gatewayID, GatewayAddress: f.gatewayAddr})
		}
		maxTTL := 3 * time.Minute
		if opts.maxTTL > 0 {
			maxTTL = opts.maxTTL
		}
		d.PAM = PAMConfig{Enabled: true, RequiredApprovals: 2, DefaultTTL: time.Minute, MaxTTL: maxTTL, ExpiryInterval: 50 * time.Millisecond,
			RecordingRetention: opts.recordingRetention, AutoApprovalAlone: opts.autoApprovalAlone, Attestors: []attest.Attestor{servedPAMAttestor{}},
			PostgresTargets: []PAMPostgresTarget{{TenantID: servedTestTenant, ID: "pg-gw", ProviderID: "pam-pg-provider",
				AllowedRoles: []string{"readonly"}, GatewayAgentID: gatewayID, GatewayAddress: f.gatewayAddr}},
			DatabaseTargets: databaseTargets}
		if opts.personalOIDC != nil {
			d.OIDC = *opts.personalOIDC
			d.PAM.PostgresTargets[0].AllowPersonalSessions = true
		}
		d.ArchiveObjectStore = f.objects.Open(t)
		if opts.versionedObjects {
			f.versioned = s3test.NewVersionedStore(f.objects.Open(t))
			d.ArchiveObjectStore = f.versioned
		}
		d.AuditSigningKey = f.auditKey
		if opts.agentBroker {
			d.AgentBroker = AgentBrokerConfig{Enabled: true, TrustDomain: "served.test", PolicyModule: servedBrokerAllowPolicy}
		}
	})
	h := f.h
	beat := &transport.HeartbeatRequest{AgentID: h.agent, Version: "a255", Status: "active"}
	if opts.commandRules {
		beat.Executors = &transport.ExecutorReport{Version: "a262", Kinds: []transport.ExecutorKind{{Kind: relay.KindAccessGatewaySession}, {Kind: relay.KindAccessGatewayRulesSession}, {Kind: relay.KindAccessGatewaySSHRulesSession}, {Kind: relay.KindAccessGatewayMySQLRulesSession}, {Kind: relay.KindAccessGatewayRedisRulesSession}, {Kind: relay.KindAccessGatewayMongoRulesSession}, {Kind: relay.KindAccessGatewayClickHouseRulesSession}}}
	}
	if _, err := h.client.Heartbeat(context.Background(), beat); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	f.ctx = ctx
	startServedExternalCADispatcher(t, h.servedHarness)
	if opts.unrecorded {
		h.srv.pam.recordings, h.srv.pam.gatewayRecordingOptional = nil, true
	}
	if opts.clock != nil {
		h.srv.pam.clock = opts.clock
	}
	go h.srv.RunPAMSessionExpiry(ctx)

	caPub, err := h.srv.protocols.ssh.AuthorityKey()
	if err != nil {
		t.Fatal(err)
	}
	f.sshd = startPAMSSHD(t, caPub)
	var pins []string
	for _, keyType := range []string{"ed25519", "ecdsa", "rsa"} {
		out, err := pamDockerOutput(t, 15*time.Second, "exec", f.sshd.Name, "ssh-keygen", "-lf", "/etc/ssh/ssh_host_"+keyType+"_key.pub")
		fields := strings.Fields(string(out))
		if err != nil || len(fields) < 2 {
			t.Fatalf("host key fingerprint: %v %s", err, out)
		}
		pins = append(pins, fields[1])
	}
	f.requester = seedScopedTokenSubject(t, h.store, h.tenant, "pam-requester", "access:read", "access:write")
	f.reviewerOne = seedScopedTokenSubject(t, h.store, h.tenant, "pam-reviewer-one", "access:approve")
	f.reviewerTwo = seedScopedTokenSubject(t, h.store, h.tenant, "pam-reviewer-two", "access:approve")
	f.operator = seedScopedTokenSubject(t, h.store, h.tenant, "pam-operator", "access:read", "access:targets.write", "access:terminate")
	f.auditor = seedScopedTokenSubject(t, h.store, h.tenant, "pam-auditor", "access:read", "recordings:read", "recordings:export")
	if status, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/access/targets", f.operator, "fixture-ssh-target", map[string]any{
		"id": "ssh-gw", "target_type": "ssh", "host": "127.0.0.1", "port": f.sshd.Port, "principals": []string{"alice"},
		"gateway_agent_id": gatewayID, "gateway_address": f.gatewayAddr, "host_key_fingerprints": pins}); status != http.StatusCreated {
		t.Fatalf("register the SSH target = %d %s", status, body)
	}
	cert, err := mtls.NewRenewingServerCertificate(h.srv.AgentCACertPEM(), []string{"127.0.0.1"}, func(csr []byte) ([]byte, error) {
		resp, err := h.client.SignGatewayServerCertificate(context.Background(), &transport.SignGatewayServerCertificateRequest{CSRDER: csr, Hosts: []string{"127.0.0.1"}})
		if err != nil {
			return nil, err
		}
		block, _ := pem.Decode(resp.CertificatePEM)
		if block == nil {
			return nil, fmt.Errorf("not PEM")
		}
		return block.Bytes, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cert.Close)
	ln, err := mtls.GatewayWrapListener(raw, cert)
	if err != nil {
		t.Fatal(err)
	}
	f.gw, err = accessgateway.New(accessgateway.Config{Channel: &sshCollectionServedChannel{t: t, h: h}, Listener: ln,
		// Every agent RPC shares one per-certificate allowance (4 a second).
		// Poll well inside it, so a held command's review reads are admitted.
		ClaimInterval: time.Second, ExtendInterval: 2 * time.Second,
		Logf: func(format string, args ...any) {
			_, _ = f.gatewayLog.Write([]byte(strings.TrimSpace(fmt.Sprintf(format, args...)) + "\n"))
		}})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = f.gw.Run(ctx) }()
	f.api = httptest.NewServer(h.srv.Handler())
	t.Cleanup(f.api.Close)
	return f
}

// open requests, has both reviewers approve, and opens one session.
// vaultClientDSN installs the fixture CA into a vaulted account's DSN so a
// test can sign in to the database directly.
func (f *gatewayFixture) vaultClientDSN(dsn string) string {
	f.t.Helper()
	return pamPostgresClientDSN(f.t, dsn, f.pgAdminDSN)
}

// vaultSignInOptions trust the fixture PostgreSQL's CA for a direct sign-in
// with a revealed vaulted credential, which carries no CA file path.
func (f *gatewayFixture) vaultSignInOptions() pgsignin.Options {
	f.t.Helper()
	adminURL, err := url.Parse(f.pgAdminDSN)
	if err != nil || adminURL.Query().Get("sslrootcert") == "" {
		f.t.Fatalf("fixture administrator DSN has no CA root: %v", err)
	}
	pemBytes, err := os.ReadFile(adminURL.Query().Get("sslrootcert"))
	if err != nil {
		f.t.Fatal(err)
	}
	return pgsignin.Options{RootCAPEM: pemBytes}
}

func (f *gatewayFixture) open(key string, req map[string]any) servedPAMSessionResponse {
	f.t.Helper()
	req["reason"], req["method"] = "gateway fixture", "stub_pam"
	req["payload_base64"] = base64.StdEncoding.EncodeToString([]byte("genuine"))
	return servedPAMReviewedOpen(f.t, f.h.servedHarness, f.requester, f.reviewerOne, f.reviewerTwo, key, req)
}

func (f *gatewayFixture) openSSH(key string, ttlSeconds int) servedPAMSessionResponse {
	return f.open(key, map[string]any{"target_type": "ssh", "target_id": "ssh-gw", "role": "user", "ssh_principal": "alice", "ttl_seconds": ttlSeconds})
}

func (f *gatewayFixture) openPostgres(key string, ttlSeconds int) servedPAMSessionResponse {
	return f.open(key, map[string]any{"target_type": "postgres", "target_id": "pg-gw", "role": "readonly", "ttl_seconds": ttlSeconds})
}

// connect runs the CLI tunnel for a session until ready reports its output
// shows the tunnel is up.
func (f *gatewayFixture) connect(sessionID, ticket string, ready func(string) bool) (string, func()) {
	f.t.Helper()
	ticketFile := filepath.Join(f.dir, sessionID+"-"+strconv.FormatInt(time.Now().UnixNano(), 36)+".ticket")
	if err := os.WriteFile(ticketFile, []byte(ticket+"\n"), 0o600); err != nil {
		f.t.Fatal(err)
	}
	var out lockedBuffer
	cctx, ccancel := context.WithCancel(f.ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		cli.Run(cctx, []string{"access", "sessions", "connect", sessionID, "--ticket-file", ticketFile, "--listen", "127.0.0.1:0"},
			cli.Env{Server: f.api.URL, Token: f.requester, Tenant: f.h.tenant, HTTPClient: f.api.Client()}, strings.NewReader(""), &out, &out)
	}()
	for start := time.Now(); !ready(out.String()); time.Sleep(100 * time.Millisecond) {
		select {
		case <-done:
			f.t.Fatalf("CLI connect exited: %s (gateway: %s)", out.String(), f.gatewayLog.String())
		default:
		}
		if time.Since(start) > 30*time.Second {
			f.t.Fatalf("CLI tunnel not ready: %s", out.String())
		}
	}
	return out.String(), func() {
		// A local client can be refused after the tunnel printed its address.
		// Emit a fixed reason without echoing the CLI transcript or an account.
		if f.t.Failed() {
			if reason := gatewayLocalAdmissionDiagnostic(out.String()); reason != "" {
				f.t.Log(reason)
			}
		}
		ccancel()
		<-done
	}
}

func gatewayLocalAdmissionDiagnostic(output string) string {
	switch {
	case strings.Contains(output, "trstctl: refused a local connection:"):
		return "The CLI could not identify the local client socket owner. The client did not reach the gateway."
	case strings.Contains(output, "trstctl: refused a connection to the session tunnel from another local user"):
		return "The CLI refused a local client owned by another account before gateway admission."
	case strings.Contains(output, "trstctl: gateway refused the connection:"):
		return "The gateway refused admission after the CLI accepted the local client."
	case strings.Contains(output, "trstctl: gateway answer:"):
		return "The CLI could not read the gateway admission reply."
	case strings.Contains(output, "trstctl: gateway:"):
		return "The CLI could not establish the protected connection to the gateway."
	}
	return ""
}

func TestGatewayDiagnosticDistinguishesLocalAdmissionFromTargetFailure(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"trstctl: refused a local connection: OS error (private-example)", "could not identify"},
		{"trstctl: refused a connection to the session tunnel from another local user (uid 90125)", "another account"},
		{"trstctl: gateway refused the connection: private-example", "refused admission"},
		{"trstctl: gateway answer: private-example", "admission reply"},
		{"trstctl: gateway: private-example", "protected connection"},
		{"trstctl: target closed a connection: private-example", ""},
	} {
		got := gatewayLocalAdmissionDiagnostic(tc.input)
		if (tc.want == "" && got != "") || !strings.Contains(got, tc.want) || strings.Contains(got, "90125") || strings.Contains(got, "private-example") {
			t.Errorf("local admission diagnostic mismatch for %q", tc.want)
		}
	}
}

var fixtureSSHCommand = regexp.MustCompile(`ssh -p (\d+) -o UserKnownHostsFile=(\S+) `)

// sshTunnel opens the CLI tunnel for an SSH session and returns how a stock
// client with no credential reaches it.
func (f *gatewayFixture) sshTunnel(session servedPAMSessionResponse) (func(command ...string) *exec.Cmd, func()) {
	f.t.Helper()
	out, stop := f.connect(session.ID, session.Gateway.Ticket, fixtureSSHCommand.MatchString)
	m := fixtureSSHCommand.FindStringSubmatch(out)
	command := func(remote ...string) *exec.Cmd {
		args := []string{"-F", "/dev/null", "-o", "IdentitiesOnly=yes", "-o", "IdentityFile=/dev/null", "-o", "IdentityAgent=none",
			"-o", "BatchMode=yes", "-o", "UserKnownHostsFile=" + m[2], "-o", "StrictHostKeyChecking=yes", "-p", m[1], "client@127.0.0.1"}
		return exec.CommandContext(f.ctx, "ssh", append(args, remote...)...) // #nosec G204 -- the stock ssh client against the test's own tunnel (CWE-78)
	}
	return command, stop
}

var fixturePostgresListen = regexp.MustCompile(`connect your client to (127\.0\.0\.1:\d+)`)

// postgresTunnel opens the CLI tunnel for a PostgreSQL session and returns
// the loopback address a stock client connects to.
func (f *gatewayFixture) postgresTunnel(session servedPAMSessionResponse) (string, func()) {
	f.t.Helper()
	out, stop := f.connect(session.ID, session.Gateway.Ticket, fixturePostgresListen.MatchString)
	return fixturePostgresListen.FindStringSubmatch(out)[1], stop
}

// sessionRead reads a session as the requester sees it.
func (f *gatewayFixture) sessionRead(id string) map[string]any {
	f.t.Helper()
	status, body := secretsReq(f.t, f.h.servedHarness, http.MethodGet, "/api/v1/access/sessions/"+id, f.requester, nil)
	if status != http.StatusOK {
		f.t.Fatalf("read session %s = %d %s", id, status, body)
	}
	return decodeJSONMap(f.t, body)
}
