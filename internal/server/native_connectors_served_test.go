// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/a10"
	"trstctl.com/trstctl/internal/connector/a10/a10test"
	"trstctl.com/trstctl/internal/connector/acm"
	"trstctl.com/trstctl/internal/connector/acm/acmtest"
	"trstctl.com/trstctl/internal/connector/azurekv"
	"trstctl.com/trstctl/internal/connector/azurekv/azurekvtest"
	"trstctl.com/trstctl/internal/connector/elasticsearch"
	"trstctl.com/trstctl/internal/connector/example"
	"trstctl.com/trstctl/internal/connector/kemp"
	"trstctl.com/trstctl/internal/connector/kemp/kemptest"
	"trstctl.com/trstctl/internal/connector/mysql"
	"trstctl.com/trstctl/internal/connector/postgresql"
	"trstctl.com/trstctl/internal/connector/rabbitmq"
	"trstctl.com/trstctl/internal/connector/tomcat"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/servedstatus"
	"trstctl.com/trstctl/internal/store"
)

func TestServedNativeConnectorRegistryDeploysToACMAndAzureKVEmulators(t *testing.T) {
	const (
		awsAccessKey = "AKIDCLM05"
		awsSecretKey = "CLM05SecretKeyForSigV4Only" // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
		acmTargetARN = "arn:aws:acm:us-east-1:123456789012:certificate/clm-05"
		azureToken   = "clm-05-azure-token" // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
		azureCert    = "clm-05-web"
	)

	acmSrv := acmtest.New(awsAccessKey, awsSecretKey)
	defer acmSrv.Close()
	kvSrv := azurekvtest.New(azureToken)
	defer kvSrv.Close()

	reg := connector.NewRegistry(func(name string) connector.Ops {
		switch name {
		case "aws-acm":
			return connector.NewHTTPOps(acmSrv.Client())
		case "azure-keyvault":
			return connector.NewHTTPOps(kvSrv.Client())
		default:
			return connector.NewHTTPOps(nil)
		}
	})
	reg.Register(acm.New("us-east-1", acm.Credentials{
		AccessKeyID:     awsAccessKey,
		SecretAccessKey: []byte(awsSecretKey),
	}, acm.WithEndpoint(acmSrv.URL())))
	reg.Register(azurekv.New(kvSrv.URL(), azurekv.StaticToken([]byte(azureToken))))

	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.ConnectorRegistry = reg
	})
	tok := seedScopedToken(t, h.store, h.tenant, "connectors:read")

	certPEM, keyPEM := servedNativeDeployCredential(t, h, "clm-05.served.test")
	defer secret.Wipe(keyPEM)
	if err := crypto.VerifyCertKeyMatchPEM(certPEM, keyPEM); err != nil {
		t.Fatalf("test credential mismatch: %v", err)
	}

	enqueueServedConnectorDeploy(t, h, "clm-05-acm", "aws-acm", connector.NewDeployment(acmTargetARN, certPEM, keyPEM))
	enqueueServedConnectorDeploy(t, h, "clm-05-azure-kv", "azure-keyvault", connector.NewDeployment(azureCert, certPEM, keyPEM))
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain native connector outbox: %v", err)
	}

	acmImport, ok := acmSrv.Imported(acmTargetARN)
	if !ok {
		t.Fatalf("served aws-acm deploy did not import into the ACM emulator")
	}
	if !bytes.Equal(acmImport.Certificate, certPEM) || !bytes.Equal(acmImport.PrivateKey, keyPEM) {
		t.Fatalf("ACM emulator received the wrong credential")
	}
	kvImport, ok := kvSrv.Imported(azureCert)
	if !ok {
		t.Fatalf("served azure-keyvault deploy did not import into the Key Vault emulator")
	}
	if !bytes.Contains(kvImport.PEM, keyPEM) || !bytes.Contains(kvImport.PEM, certPEM) {
		t.Fatalf("Key Vault emulator received bundle without the issued cert and key")
	}

	deliveries := connectorDeliveries(t, h, tok)
	want := map[string]string{
		"aws-acm":        acmTargetARN,
		"azure-keyvault": azureCert,
	}
	for _, got := range deliveries.Items {
		if want[got.Connector] != got.Target {
			continue
		}
		if got.Status != "delivered" || got.Reason != "native_delivered" || got.Fingerprint == "" {
			t.Fatalf("bad native connector receipt for %s: %+v", got.Connector, got)
		}
		delete(want, got.Connector)
	}
	if len(want) != 0 {
		t.Fatalf("missing delivered connector receipts for %+v; got %s", want, deliveries.Raw)
	}
	if !h.hasEvent(t, "connector.delivery.recorded") {
		t.Fatal("native connector deployment did not emit connector.delivery.recorded")
	}
}

func TestServedControlPlaneCloudPreviewUsesOutboxAndChangesNothing(t *testing.T) {
	const (
		awsAccessKey = "AKIDF27PREVIEW"
		awsSecretKey = "F27PreviewSecretKeyForSigV4Only" // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798).
		acmTargetARN = "arn:aws:acm:us-east-1:123456789012:certificate/f27-preview"
	)
	provider := acmtest.New(awsAccessKey, awsSecretKey)
	defer provider.Close()

	reg := connector.NewRegistry(func(string) connector.Ops {
		return connector.NewHTTPOps(provider.Client())
	})
	reg.Register(acm.New("us-east-1", acm.Credentials{
		AccessKeyID: awsAccessKey, SecretAccessKey: []byte(awsSecretKey),
	}, acm.WithEndpoint(provider.URL())))
	if err := reg.DeclareTargetVantage("aws-acm", connector.VantageControlPlane); err != nil {
		t.Fatal(err)
	}

	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.ConnectorRegistry = reg
	})
	tok := seedScopedToken(t, h.store, h.tenant, "connectors:read", "connectors:write")
	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/connectors/targets", tok, map[string]any{
		"name": acmTargetARN, "connector": "aws-acm", "config": map[string]any{},
	})
	if status != http.StatusCreated {
		t.Fatalf("create target: status %d body %s", status, body)
	}
	var target store.DeploymentTarget
	if err := json.Unmarshal(body, &target); err != nil || target.ID == "" {
		t.Fatalf("decode target: %v body=%s", err, body)
	}
	target, err := h.store.GetDeploymentTarget(t.Context(), h.tenant, target.ID)
	if err != nil || target.RevisionID == "" {
		t.Fatalf("load immutable target revision: target=%+v err=%v", target, err)
	}

	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/connectors/targets/"+target.ID+"/test", tok, nil)
	if status != http.StatusAccepted || !jsonContains(t, body, servedstatus.ConnectorTestQueued) {
		t.Fatalf("queue preview: status %d body %s", status, body)
	}
	if provider.PreviewCalls() != 0 || provider.Calls() != 0 {
		t.Fatal("request handler contacted or mutated the provider before outbox delivery")
	}
	var queued struct {
		IdempotencyKey string `json:"idempotency_key"`
	}
	if err := json.Unmarshal(body, &queued); err != nil || queued.IdempotencyKey == "" {
		t.Fatalf("decode queued receipt: %v body=%s", err, body)
	}

	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain control-plane preview: %v", err)
	}
	if provider.PreviewCalls() != 1 || provider.Calls() != 0 {
		t.Fatalf("preview calls=%d import calls=%d, want 1/0", provider.PreviewCalls(), provider.Calls())
	}
	if _, exists := provider.Imported(acmTargetARN); exists {
		t.Fatal("served effect-free preview imported a certificate")
	}
	deliveries := connectorDeliveries(t, h, tok)
	found := false
	for _, receipt := range deliveries.Items {
		if receipt.Destination == "connector.test" && receipt.Status == servedstatus.ConnectorTestPlanned &&
			receipt.Connector == "aws-acm" && receipt.Target == acmTargetARN &&
			receipt.IdempotencyKey == queued.IdempotencyKey+":result" {
			found = true
			if !strings.Contains(receipt.Detail, "ListCertificates") || strings.Contains(receipt.Detail, awsSecretKey) {
				t.Fatalf("unsafe or unhelpful preview receipt: %+v", receipt)
			}
		}
	}
	if !found {
		t.Fatalf("no terminal control-plane preview receipt: %s", deliveries.Raw)
	}
	if !h.hasEvent(t, "connector.delivery.recorded") {
		t.Fatal("control-plane preview did not emit event-sourced receipt evidence")
	}
}

func TestServedConnectorDeployOutboxSealsPrivateKeyBeforeDispatch(t *testing.T) {
	ops := connector.NewMemoryOps()
	reg := connector.NewRegistry(func(string) connector.Ops { return ops })
	reg.Register(example.New("/deploy", "reload-service"))

	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.ConnectorRegistry = reg
	})
	ctx := context.Background()

	owner, err := h.srv.orch.CreateOwner(ctx, h.tenant, "service", "sealed-outbox-owner", "")
	if err != nil {
		t.Fatalf("create owner: %v", err)
	}
	attrs, err := json.Marshal(map[string]any{
		"connector": "filereload",
		"target":    "/deploy",
	})
	if err != nil {
		t.Fatal(err)
	}
	ident, err := h.srv.orch.CreateIdentity(ctx, h.tenant, store.Identity{
		Kind:       store.KindX509Certificate,
		Name:       "sealed-outbox.served.test",
		OwnerID:    owner.ID,
		Attributes: attrs,
	})
	if err != nil {
		t.Fatalf("create identity: %v", err)
	}
	if err := h.srv.orch.Transition(ctx, h.tenant, ident.ID, orchestrator.StateIssued, "issue connector-backed identity"); err != nil {
		t.Fatalf("transition to issued: %v", err)
	}

	if n, err := h.srv.outbox.Dispatch(ctx, h.srv.obHandler); err != nil || n != 1 {
		t.Fatalf("dispatch ca.issue = (%d, %v), want (1, nil)", n, err)
	}
	row := pendingServedOutboxByDestination(t, h, "connector.deploy")
	if bytes.Contains(row.Payload, []byte("PRIVATE KEY")) {
		t.Fatalf("connector.deploy outbox payload contains PEM marker: %q", row.Payload)
	}

	if n, err := h.srv.outbox.Dispatch(ctx, h.srv.obHandler); err != nil || n != 1 {
		t.Fatalf("dispatch connector.deploy = (%d, %v), want (1, nil)", n, err)
	}
	keyPEM, ok := ops.File("/deploy/tls.key")
	if !ok || !bytes.Contains(keyPEM, []byte("BEGIN PRIVATE KEY")) {
		t.Fatalf("connector did not receive the private key after sealed dispatch")
	}
	var decoded connector.DeployPayload
	if err := json.Unmarshal(row.Payload, &decoded); err == nil && bytes.Equal(decoded.KeyPEM, keyPEM) {
		t.Fatal("connector.deploy outbox payload is a reversible plaintext DeployPayload carrying the private key")
	}
	if bytes.Contains(row.Payload, keyPEM) {
		t.Fatal("connector.deploy outbox payload contains the exact private key PEM bytes")
	}
	if bytes.Contains(row.Payload, []byte(base64.StdEncoding.EncodeToString(keyPEM))) {
		t.Fatal("connector.deploy outbox payload contains a base64 copy of the private key PEM")
	}
}

func TestConnectorDeployPayloadSealerHidesKeyAndBindsAAD(t *testing.T) {
	kek, err := seal.NewLocalKEK(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatalf("NewLocalKEK: %v", err)
	}
	t.Cleanup(kek.Destroy)

	keyPEM := []byte("-----BEGIN PRIVATE KEY-----\nunit-test-key\n-----END PRIVATE KEY-----\n")
	payload, err := connector.EncodeIdentityDeploy("filereload", "identity-1", connector.Deployment{
		Target:      "/deploy",
		CertPEM:     []byte("cert"),
		KeyPEM:      keyPEM,
		Fingerprint: "fingerprint-1",
	})
	if err != nil {
		t.Fatalf("encode connector deploy: %v", err)
	}
	handler := &issuanceDispatcher{connectorPayloadKey: kek}
	sealedPayload, err := handler.sealConnectorDeployBytes(context.Background(), "tenant-1", "connector.deploy", "deploy-1", payload)
	if err != nil {
		t.Fatalf("seal connector deploy: %v", err)
	}
	if bytes.Contains(sealedPayload, []byte("PRIVATE KEY")) || bytes.Contains(sealedPayload, keyPEM) {
		t.Fatalf("sealed payload leaked key material: %q", sealedPayload)
	}
	if bytes.Contains(sealedPayload, []byte(base64.StdEncoding.EncodeToString(keyPEM))) {
		t.Fatal("sealed payload contains a base64 copy of the private key")
	}
	var decoded connector.DeployPayload
	if err := json.Unmarshal(sealedPayload, &decoded); err == nil && bytes.Equal(decoded.KeyPEM, keyPEM) {
		t.Fatal("sealed payload still decodes as a plaintext connector deploy body")
	}

	msg := orchestrator.Message{
		TenantID:       "tenant-1",
		Destination:    "connector.deploy",
		IdempotencyKey: "deploy-1",
		Payload:        sealedPayload,
	}
	got, identityID, detail, err := handler.resolveDeployPayload(context.Background(), msg)
	if err != nil {
		t.Fatalf("open sealed connector deploy: %v", err)
	}
	defer secret.Wipe(got.KeyPEM)
	if identityID == nil || *identityID != "identity-1" || detail != "sealed connector deploy payload" {
		t.Fatalf("sealed metadata identity=%v detail=%q", identityID, detail)
	}
	if !bytes.Equal(got.KeyPEM, keyPEM) || got.Fingerprint != "fingerprint-1" {
		t.Fatal("sealed connector deploy did not round-trip credential material")
	}

	msg.IdempotencyKey = "deploy-2"
	if _, _, _, err := handler.resolveDeployPayload(context.Background(), msg); err == nil {
		t.Fatal("sealed connector deploy opened with the wrong idempotency-key AAD")
	}
}

func TestServedLoadBalancerConnectorBreadthCAPDEP01(t *testing.T) {
	const (
		a10User   = "admin"
		a10Pass   = "a10-secret"
		a10Target = "payments-client-ssl"
		kempToken = "kemp-token"
		kempVS    = "vs-payments-443"
	)

	a10Srv := a10test.New(a10User, a10Pass, a10Target)
	defer a10Srv.Close()
	kempSrv := kemptest.New([]byte(kempToken), kempVS)
	defer kempSrv.Close()

	reg := connector.NewRegistry(func(name string) connector.Ops {
		switch name {
		case "a10":
			return connector.NewHTTPOps(a10Srv.Client())
		case "kemp":
			return connector.NewHTTPOps(kempSrv.Client())
		default:
			return connector.NewHTTPOps(nil)
		}
	})
	reg.Register(a10.New(a10Srv.URL(), a10User, []byte(a10Pass)))
	reg.Register(kemp.New(kempSrv.URL(), []byte(kempToken)))

	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.ConnectorRegistry = reg
	})
	tok := seedScopedToken(t, h.store, h.tenant, "connectors:read", "connectors:write", "secrets:read")

	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/connectors/catalog", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("connector catalog: status %d body %s", status, body)
	}
	for _, want := range []string{`"name":"f5"`, `"name":"netscaler"`, `"name":"a10"`, `"name":"kemp"`} {
		if !jsonContains(t, body, want) {
			t.Fatalf("connector catalog missing %s: %s", want, body)
		}
	}

	for _, tc := range []struct {
		name      string
		connector string
		target    string
	}{
		{name: "dc1/a10/payments", connector: "a10", target: a10Target},
		{name: "dc1/kemp/payments", connector: "kemp", target: kempVS},
	} {
		status, body = secretsReq(t, h, http.MethodPost, "/api/v1/connectors/targets", tok, map[string]any{
			"name":      tc.name,
			"connector": tc.connector,
			"config": map[string]any{
				"target":         tc.target,
				"credential_ref": "secret://connectors/" + tc.connector + "/payments",
			},
		})
		if status != http.StatusCreated {
			t.Fatalf("create %s target: status %d body %s", tc.connector, status, body)
		}
	}

	certPEM, keyPEM := servedNativeDeployCredential(t, h, "cap-dep-01.served.test")
	defer secret.Wipe(keyPEM)
	enqueueServedConnectorDeploy(t, h, "cap-dep-01-a10", "a10", connector.NewDeployment(a10Target, certPEM, keyPEM))
	enqueueServedConnectorDeploy(t, h, "cap-dep-01-kemp", "kemp", connector.NewDeployment(kempVS, certPEM, keyPEM))
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain load-balancer connector outbox: %v", err)
	}

	a10Binding, ok := a10Srv.Binding(a10Target)
	if !ok || !bytes.Equal(a10Binding.Certificate, certPEM) || !bytes.Equal(a10Binding.PrivateKey, keyPEM) {
		t.Fatalf("A10 connector did not bind the renewed credential: %+v ok=%v", a10Binding, ok)
	}
	kempBinding, ok := kempSrv.Binding(kempVS)
	if !ok || !bytes.Equal(kempBinding.Certificate, certPEM) || !bytes.Equal(kempBinding.PrivateKey, keyPEM) {
		t.Fatalf("Kemp connector did not bind the renewed credential: %+v ok=%v", kempBinding, ok)
	}

	deliveries := connectorDeliveries(t, h, tok)
	want := map[string]string{"a10": a10Target, "kemp": kempVS}
	for _, got := range deliveries.Items {
		if want[got.Connector] != got.Target {
			continue
		}
		if got.Status != "delivered" || got.Reason != "native_delivered" || got.Fingerprint == "" {
			t.Fatalf("bad load-balancer connector receipt for %s: %+v", got.Connector, got)
		}
		delete(want, got.Connector)
	}
	if len(want) != 0 {
		t.Fatalf("missing delivered load-balancer connector receipts for %+v; got %s", want, deliveries.Raw)
	}
}

func TestServedPublishedConnectorCatalogCAPDEP09(t *testing.T) {
	type targetSpec struct {
		name     string
		certPath string
		keyPath  string
	}
	specs := []targetSpec{
		{name: "postgresql", certPath: "/etc/postgresql/tls/server.crt", keyPath: "/etc/postgresql/tls/server.key"},
		{name: "mysql", certPath: "/etc/mysql/tls/server-cert.pem", keyPath: "/etc/mysql/tls/server-key.pem"},
		{name: "rabbitmq", certPath: "/etc/rabbitmq/tls/server.crt", keyPath: "/etc/rabbitmq/tls/server.key"},
		{name: "elasticsearch", certPath: "/etc/elasticsearch/certs/http.crt", keyPath: "/etc/elasticsearch/certs/http.key"},
		{name: "tomcat", certPath: "/etc/tomcat/tls/server.crt", keyPath: "/etc/tomcat/tls/server.key"},
	}
	opsByName := map[string]*connector.MemoryOps{}
	for _, spec := range specs {
		opsByName[spec.name] = connector.NewMemoryOps()
	}
	reg := connector.NewRegistry(func(name string) connector.Ops {
		return opsByName[name]
	})
	reg.Register(postgresql.New(specs[0].certPath, specs[0].keyPath))
	reg.Register(mysql.New(specs[1].certPath, specs[1].keyPath))
	reg.Register(rabbitmq.New(specs[2].certPath, specs[2].keyPath))
	reg.Register(elasticsearch.New(specs[3].certPath, specs[3].keyPath))
	reg.Register(tomcat.New(specs[4].certPath, specs[4].keyPath))
	for _, spec := range specs {
		if err := reg.DeclareTargetVantage(spec.name, connector.VantageHostAgent); err != nil {
			t.Fatalf("declare %s host vantage: %v", spec.name, err)
		}
	}

	role := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, []string{agentJobKindEndpointRenew}, func(d *Deps) {
		d.ConnectorRegistry = reg
	})
	h := role.servedHarness
	hostID := registeredRoleAgentID(t, role)
	tok := seedScopedToken(t, h.store, h.tenant, "connectors:read", "connectors:write", "secrets:read")

	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/connectors/catalog", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("connector catalog: status %d body %s", status, body)
	}
	var catalog struct {
		Items []struct {
			Name string `json:"name"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(body), &catalog); err != nil {
		t.Fatalf("decode catalog: %v body %s", err, body)
	}
	if got, want := len(catalog.Items), 24; got < want {
		t.Fatalf("published connector catalog has %d entries, want at least %d: %s", got, want, body)
	}
	catalogBody := body
	for _, spec := range specs {
		if !jsonContains(t, catalogBody, `"name":"`+spec.name+`"`) {
			t.Fatalf("connector catalog missing %q: %s", spec.name, catalogBody)
		}
		status, body = secretsReq(t, h, http.MethodPost, "/api/v1/connectors/targets", tok, map[string]any{
			"name":      "catalog/" + spec.name + "/prod",
			"connector": spec.name,
			"config": map[string]any{
				"credential_ref": "secret://connectors/" + spec.name + "/prod",
				"executor":       "agent", "required_agent_role": mtls.AgentRoleHost, "required_agent_id": hostID,
				"cert_path": spec.certPath,
				"key_path":  spec.keyPath,
			},
		})
		if status != http.StatusCreated {
			t.Fatalf("create %s target: status %d body %s", spec.name, status, body)
		}
	}

	certPEM, keyPEM := servedNativeDeployCredential(t, h, "cap-dep-09.served.test")
	defer secret.Wipe(keyPEM)
	for _, spec := range specs {
		enqueueServedConnectorDeploy(t, h, "cap-dep-09-"+spec.name, spec.name, connector.NewDeployment("prod", certPEM, keyPEM))
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain published connector catalog outbox: %v", err)
	}
	// These five catalog additions are host-vantage connectors. Publishing them
	// must not mean the control-plane registry may execute them: the same
	// in-memory Ops objects used by the old acceptance test make any accidental
	// local write directly observable.
	for _, spec := range specs {
		ops := opsByName[spec.name]
		if _, ok := ops.File(spec.certPath); ok {
			t.Fatalf("%s wrote certificate to control-plane path %s; host work must be deferred to an agent", spec.name, spec.certPath)
		}
		if _, ok := ops.File(spec.keyPath); ok {
			t.Fatalf("%s wrote private key to control-plane path %s; host work must be deferred to an agent", spec.name, spec.keyPath)
		}
		var status, role string
		var attempts int
		if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(t.Context(),
				`SELECT status, attempts, COALESCE(required_agent_role, '') FROM outbox
				  WHERE tenant_id = $1 AND idempotency_key = $2`,
				h.tenant, "cap-dep-09-"+spec.name).Scan(&status, &attempts, &role)
		}); err != nil {
			t.Fatalf("read %s deploy row: %v", spec.name, err)
		}
		if status != "pending" || attempts != 0 || role != "host" {
			t.Fatalf("%s deploy row = status %q attempts %d role %q, want pending/0/host", spec.name, status, attempts, role)
		}
	}
	if got := connectorDeliveries(t, h, tok); len(got.Items) != 0 {
		t.Fatalf("host catalog deploys produced control-plane receipts: %s", got.Raw)
	}
}

func TestServedEndpointBindingPushesCredentialsCAPLIFE05(t *testing.T) {
	const (
		awsAccessKey = "AKIDCAPLIFE05"
		awsSecretKey = "CAPLIFE05SecretKeyForSigV4Only" // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
		acmARN       = "arn:aws:acm:us-east-1:123456789012:certificate/cap-life-05"
		azureToken   = "cap-life-05-azure-token" // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
		azureName    = "cap-life-05-web"
		kempToken    = "cap-life-05-kemp-token" // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
		kempVS       = "vs-cap-life-05-443"
	)

	acmSrv := acmtest.New(awsAccessKey, awsSecretKey)
	defer acmSrv.Close()
	azureSrv := azurekvtest.New(azureToken)
	defer azureSrv.Close()
	kempSrv := kemptest.New([]byte(kempToken), kempVS)
	defer kempSrv.Close()

	reg := connector.NewRegistry(func(name string) connector.Ops {
		switch name {
		case "aws-acm":
			return connector.NewHTTPOps(acmSrv.Client())
		case "azure-keyvault":
			return connector.NewHTTPOps(azureSrv.Client())
		case "kemp":
			return connector.NewHTTPOps(kempSrv.Client())
		default:
			return nil
		}
	})
	reg.Register(acm.New("us-east-1", acm.Credentials{
		AccessKeyID: awsAccessKey, SecretAccessKey: []byte(awsSecretKey),
	}, acm.WithEndpoint(acmSrv.URL())))
	reg.Register(azurekv.New(azureSrv.URL(), azurekv.StaticToken([]byte(azureToken))))
	reg.Register(kemp.New(kempSrv.URL(), []byte(kempToken)))
	for name, vantage := range map[string]connector.TargetVantage{
		"aws-acm": connector.VantageControlPlane, "azure-keyvault": connector.VantageControlPlane, "kemp": connector.VantageNetworkRelay,
	} {
		if err := reg.DeclareTargetVantage(name, vantage); err != nil {
			t.Fatalf("declare %s vantage: %v", name, err)
		}
	}

	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		withAgentChannel(d)
		d.AgentClaimableJobKinds = []string{"connector.deploy"}
		d.ConnectorRegistry = reg
	})
	tok := seedScopedToken(t, h.store, h.tenant, "owners:write", "connectors:read", "connectors:write", "certs:issue", "secrets:read")

	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/owners", tok, map[string]any{
		"kind": "workload",
		"name": "cap-life-05-owner",
	})
	if status != http.StatusCreated {
		t.Fatalf("create owner: status %d body %s", status, body)
	}
	var owner struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &owner); err != nil {
		t.Fatalf("decode owner: %v", err)
	}

	for _, tc := range []struct {
		name      string
		connector string
		route     string
		refField  string
	}{
		{name: "cap-life-05-acm.served.test", connector: "aws-acm", route: acmARN, refField: "secret_access_key_ref"},
		{name: "cap-life-05-azure.served.test", connector: "azure-keyvault", route: azureName, refField: "bearer_token_ref"},
		{name: "cap-life-05-kemp.served.test", connector: "kemp", route: kempVS, refField: "token_ref"},
	} {
		request := map[string]any{
			"owner_id":      owner.ID,
			"identity_name": tc.name,
			"reason":        "cap-life-05 automated endpoint push",
			"target": map[string]any{
				"name":      "cap-life-05/" + tc.connector + "/" + tc.name,
				"connector": tc.connector,
				"config": map[string]any{
					"target":    tc.route,
					tc.refField: "secret://connectors/" + tc.connector + "/cap-life-05",
				},
			},
		}
		if tc.connector == "kemp" {
			t.Run("relay requires a mounted delivery channel", func(t *testing.T) {
				service := h.srv.agentSvc
				if service == nil {
					t.Fatal("positive relay fixture must assemble its channel")
				}
				h.srv.agentSvc = nil
				defer func() { h.srv.agentSvc = service }()
				negative := make(map[string]any, len(request)+2)
				for key, value := range request {
					negative[key] = value
				}
				negative["issuer"] = map[string]any{"source": "platform", "id": "trstctl-issuing-ca"}
				negative["preview_fingerprint"] = strings.Repeat("0", 64)
				head, err := h.log.LastSequence(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				before, err := orchestrator.NewOutbox(h.store).Pending(t.Context(), h.tenant)
				if err != nil {
					t.Fatal(err)
				}
				for _, path := range []string{"/api/v1/lifecycle/endpoint-bindings/preview", "/api/v1/lifecycle/endpoint-bindings"} {
					code, response := secretsReq(t, h, http.MethodPost, path, tok, negative)
					if code != http.StatusServiceUnavailable || !strings.Contains(string(response), "connector.deploy") {
						t.Fatalf("unavailable relay %s: %d %s", path, code, response)
					}
				}
				after, err := h.log.LastSequence(t.Context())
				if err != nil || after != head {
					t.Fatalf("relay refusal changed events: %d -> %d %v", head, after, err)
				}
				if _, found, err := h.store.FindIdentityByName(t.Context(), h.tenant, tc.name); err != nil || found {
					t.Fatalf("relay refusal created an identity: %v %v", found, err)
				}
				pending, err := orchestrator.NewOutbox(h.store).Pending(t.Context(), h.tenant)
				if err != nil || len(pending) != len(before) {
					t.Fatalf("relay refusal changed pending effects: %d -> %d %v", len(before), len(pending), err)
				}
			})
		}
		bindingRequest := previewPlatformEndpointBinding(t, h, tok, request)
		status, body = secretsReq(t, h, http.MethodPost, "/api/v1/lifecycle/endpoint-bindings", tok, bindingRequest)
		if status != http.StatusCreated {
			t.Fatalf("create %s endpoint binding: status %d body %s", tc.connector, status, body)
		}
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain endpoint binding pushes: %v", err)
	}

	acmImport, ok := acmSrv.Imported(acmARN)
	if !ok || !bytes.Contains(acmImport.Certificate, []byte("BEGIN CERTIFICATE")) || !bytes.Contains(acmImport.PrivateKey, []byte("BEGIN PRIVATE KEY")) {
		t.Fatalf("ACM connector did not import the issued credential: %+v ok=%v", acmImport, ok)
	}
	azureImport, ok := azureSrv.Imported(azureName)
	if !ok || !bytes.Contains(azureImport.PEM, []byte("BEGIN CERTIFICATE")) || !bytes.Contains(azureImport.PEM, []byte("BEGIN PRIVATE KEY")) {
		t.Fatalf("Azure Key Vault connector did not import the issued credential: %+v ok=%v", azureImport, ok)
	}
	kempBinding, ok := kempSrv.Binding(kempVS)
	if !ok || len(kempBinding.Certificate) == 0 || len(kempBinding.PrivateKey) == 0 {
		t.Fatalf("Kemp connector did not bind the issued credential: %+v ok=%v", kempBinding, ok)
	}

	deliveries := connectorDeliveries(t, h, tok)
	delivered := map[string]bool{}
	for _, got := range deliveries.Items {
		if got.Status == "delivered" && got.Reason == "native_delivered" && got.Fingerprint != "" {
			delivered[got.Connector] = true
		}
	}
	for _, want := range []string{"aws-acm", "azure-keyvault", "kemp"} {
		if !delivered[want] {
			t.Fatalf("missing delivered CAP-LIFE-05 receipt for %s; got %s", want, deliveries.Raw)
		}
	}
}

func servedNativeDeployCredential(t *testing.T, h *servedHarness, cn string) ([]byte, []byte) {
	t.Helper()
	keyDER, err := crypto.GeneratePKCS8(crypto.ECDSAP256)
	if err != nil {
		t.Fatalf("generate deploy key: %v", err)
	}
	defer secret.Wipe(keyDER)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	signer, err := crypto.NewLockedSignerFromPKCS8(crypto.ECDSAP256, keyDER)
	if err != nil {
		secret.Wipe(keyPEM)
		t.Fatalf("load deploy signer: %v", err)
	}
	defer signer.Destroy()
	csrDER, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{
		CommonName: cn,
		DNSNames:   []string{cn},
	}, signer)
	if err != nil {
		secret.Wipe(keyPEM)
		t.Fatalf("create deploy CSR: %v", err)
	}
	certPEM, err := h.srv.IssueLeaf(t.Context(), csrDER, time.Hour)
	if err != nil {
		secret.Wipe(keyPEM)
		t.Fatalf("issue deploy leaf: %v", err)
	}
	return certPEM, keyPEM
}

func enqueueServedConnectorDeploy(t *testing.T, h *servedHarness, idemKey, connectorName string, dep connector.Deployment) {
	t.Helper()
	payload, err := connector.EncodeDeploy(connectorName, dep)
	if err != nil {
		t.Fatalf("encode connector deploy: %v", err)
	}
	handler, ok := h.srv.obHandler.(*issuanceDispatcher)
	if !ok {
		t.Fatal("served outbox handler is not the issuance dispatcher")
	}
	// Production issuance classifies the public connector name before sealing
	// and persists that demand beside the opaque payload. Keep this direct test
	// helper on the same path; classifying after sealing would lose the routing
	// fact and turn every fixture into a legacy row.
	requiredAgentRole := connectorSideEffectRoleClassifier(handler.connectorRegistry, relayPluginCarrierFor(h.store))(context.Background(), h.tenant, "connector.deploy", payload)
	payload, err = handler.sealConnectorDeployBytes(context.Background(), h.tenant, "connector.deploy", idemKey, payload)
	if err != nil {
		t.Fatalf("seal connector deploy: %v", err)
	}
	ctx := context.Background()
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		_, err := h.srv.outbox.Enqueue(ctx, tx, orchestrator.Entry{
			TenantID:          h.tenant,
			Destination:       "connector.deploy",
			IdempotencyKey:    idemKey,
			Payload:           payload,
			RequiredAgentRole: requiredAgentRole,
		})
		return err
	}); err != nil {
		t.Fatalf("enqueue connector deploy: %v", err)
	}
}

func pendingServedOutboxByDestination(t *testing.T, h *servedHarness, dest string) orchestrator.Record {
	t.Helper()
	rows, err := h.srv.outbox.Pending(context.Background(), h.tenant)
	if err != nil {
		t.Fatalf("pending outbox: %v", err)
	}
	for _, row := range rows {
		if row.Destination == dest {
			return row
		}
	}
	t.Fatalf("no pending %s outbox row in %+v", dest, rows)
	return orchestrator.Record{}
}

func connectorDeliveries(t *testing.T, h *servedHarness, tok string) connectorDeliveryList {
	t.Helper()
	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/connectors/deliveries", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("list connector deliveries: status %d body %s", status, body)
	}
	var out connectorDeliveryList
	out.Raw = body
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode connector deliveries: %v (%s)", err, body)
	}
	return out
}
