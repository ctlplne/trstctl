// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/a10/a10test"
	"trstctl.com/trstctl/internal/connector/acm/acmtest"
	"trstctl.com/trstctl/internal/connector/azurekv/azurekvtest"
	"trstctl.com/trstctl/internal/connector/cisco/ciscotest"
	"trstctl.com/trstctl/internal/connector/envoy/envoytest"
	"trstctl.com/trstctl/internal/connector/f5/f5test"
	"trstctl.com/trstctl/internal/connector/fortigate/fortigatetest"
	"trstctl.com/trstctl/internal/connector/gcpcm/gcpcmtest"
	"trstctl.com/trstctl/internal/connector/kemp/kemptest"
	"trstctl.com/trstctl/internal/connector/netscaler/netscalertest"
	"trstctl.com/trstctl/internal/connector/paloalto/paloaltotest"
)

// Does a deploy driven THROUGH THE RELAY actually reach the appliance? (epic E1)
//
// Until this file, nothing answered that. Each family had a device proof —
// its connector driven against a faithful double of its management API — and
// the relay had its own tests for refusals, capability denial and dry-run. What
// sat between them was untested: relay.Execute decodes a target config, pulls
// credentials out of redeemed material by reference name, and builds the
// connector. Every one of those is a place a deploy can be lost, and all of
// them are relay-only code that the device proofs never run.
//
// That gap is not academic. E1's whole purpose is to move these families off
// the control plane, and the control-plane path is the one with an end-to-end
// proof: the DoD suite drives a10, cisco, kemp and netscaler through the served
// API against these same emulators. Refusing the control-plane path — E1's
// acceptance criterion — without this file would have retired a proven path in
// favor of an unproven one. So the refusal waits on this, not the other way
// round.
//
// What each case asserts is deliberately not "no error": a connector that
// posted to the wrong path and got a 200 from a permissive double returns no
// error too. Each case reads the certificate back OUT of the emulator and
// compares bytes.

func TestARelayDeployReachesEveryApplianceItAdvertises(t *testing.T) {
	// A real certificate and its key: the Palo Alto connector reads the chain and
	// matches the key before it sends either.
	certPEM, keyPEM, _ := hostTestCredential(t)

	const (
		user  = "svc-trstctl"
		pass  = "appliance-secret"
		token = "appliance-token"
	)

	cases := []struct {
		connector string
		target    string
		// start returns the emulator's URL, the material the relay must have
		// redeemed for this family, the target config, and a close func.
		start func(t *testing.T) (url string, client *http.Client, material relay.Material, cfg relay.TargetConfig, verify func(t *testing.T, target, fingerprint string))
	}{
		{
			connector: "f5", target: "app",
			start: func(t *testing.T) (string, *http.Client, relay.Material, relay.TargetConfig, func(*testing.T, string, string)) {
				srv := f5test.New(user, pass, "clientssl-app")
				t.Cleanup(srv.Close)
				return srv.URL(), srv.Client(),
					relay.Material{"credential.f5_password": []byte(pass)},
					relay.TargetConfig{Username: user, PasswordRef: "credential.f5_password", ClientSSLProfile: "clientssl-app"}, // #nosec G101 -- a credential REFERENCE NAME, not a credential: the relay looks the value up in redeemed material by this key, and the indirection is the point (CWE-798)
					func(t *testing.T, _, fingerprint string) {
						// F5 names the uploaded object after the client-SSL
						// PROFILE, not the deployment target — the profile is
						// what a virtual server binds to.
						base := connector.DeployedObjectName("clientssl-app", fingerprint)
						got, ok := srv.Uploaded(base + ".crt")
						if !ok {
							t.Fatalf("f5 holds no certificate at %s.crt after a relay deploy", base)
						}
						if !bytes.Equal(got, certPEM) {
							t.Fatal("f5 stored different certificate bytes than the relay deployed")
						}
					}
			},
		},
		{
			connector: "netscaler", target: "certkey-app",
			start: func(t *testing.T) (string, *http.Client, relay.Material, relay.TargetConfig, func(*testing.T, string, string)) {
				srv := netscalertest.New(user, pass, "certkey-app")
				t.Cleanup(srv.Close)
				return srv.URL(), srv.Client(),
					relay.Material{"credential.ns_password": []byte(pass)},
					relay.TargetConfig{Username: user, PasswordRef: "credential.ns_password"}, // #nosec G101 -- a credential REFERENCE NAME, not a credential: the relay looks the value up in redeemed material by this key, and the indirection is the point (CWE-798)
					func(t *testing.T, target, fingerprint string) {
						base := connector.DeployedObjectName(target, fingerprint)
						got, ok := srv.File(base + ".crt")
						if !ok {
							t.Fatalf("netscaler holds no file at %s.crt after a relay deploy", base)
						}
						if !bytes.Equal(got, certPEM) {
							t.Fatal("netscaler stored different certificate bytes than the relay deployed")
						}
					}
			},
		},
		{
			connector: "a10", target: "payments-client-ssl",
			start: func(t *testing.T) (string, *http.Client, relay.Material, relay.TargetConfig, func(*testing.T, string, string)) {
				srv := a10test.New(user, pass, "payments-client-ssl")
				t.Cleanup(srv.Close)
				return srv.URL(), srv.Client(),
					relay.Material{"credential.a10_password": []byte(pass)},
					relay.TargetConfig{Username: user, PasswordRef: "credential.a10_password"}, // #nosec G101 -- a credential REFERENCE NAME, not a credential: the relay looks the value up in redeemed material by this key, and the indirection is the point (CWE-798)
					func(t *testing.T, target, _ string) {
						b, ok := srv.Binding(target)
						if !ok {
							t.Fatalf("a10 template %q is unbound after a relay deploy", target)
						}
						if !bytes.Equal(b.Certificate, certPEM) {
							t.Fatal("a10 bound different certificate bytes than the relay deployed")
						}
					}
			},
		},
		{
			connector: "kemp", target: "vs-payments-443",
			start: func(t *testing.T) (string, *http.Client, relay.Material, relay.TargetConfig, func(*testing.T, string, string)) {
				srv := kemptest.New([]byte(token), "vs-payments-443")
				t.Cleanup(srv.Close)
				return srv.URL(), srv.Client(),
					relay.Material{"credential.kemp_token": []byte(token)},
					relay.TargetConfig{TokenRef: "credential.kemp_token"}, // #nosec G101 -- a credential REFERENCE NAME, not a credential: the relay looks the value up in redeemed material by this key, and the indirection is the point (CWE-798)
					func(t *testing.T, target, _ string) {
						b, ok := srv.Binding(target)
						if !ok {
							t.Fatalf("kemp virtual service %q is unbound after a relay deploy", target)
						}
						if !bytes.Equal(bytes.TrimSpace(b.Certificate), bytes.TrimSpace(certPEM)) {
							t.Fatal("kemp bound different certificate bytes than the relay deployed")
						}
					}
			},
		},
		{
			connector: "cisco", target: "trstctl-app",
			start: func(t *testing.T) (string, *http.Client, relay.Material, relay.TargetConfig, func(*testing.T, string, string)) {
				srv := ciscotest.New(user, []byte(pass))
				t.Cleanup(srv.Close)
				return srv.URL(), srv.Client(),
					relay.Material{"credential.cisco_password": []byte(pass)},
					relay.TargetConfig{Username: user, PasswordRef: "credential.cisco_password"}, // #nosec G101 -- a credential REFERENCE NAME, not a credential: the relay looks the value up in redeemed material by this key, and the indirection is the point (CWE-798)
					func(t *testing.T, target, _ string) {
						got, ok := srv.Imported(target)
						if !ok {
							t.Fatalf("cisco imported nothing under %q after a relay deploy; device has %v",
								target, srv.ImportedNames())
						}
						if !bytes.Equal(got.Certificate, certPEM) {
							t.Fatal("cisco imported different certificate bytes than the relay deployed")
						}
					}
			},
		},
		{
			connector: "fortigate", target: "trstctl-app",
			start: func(t *testing.T) (string, *http.Client, relay.Material, relay.TargetConfig, func(*testing.T, string, string)) {
				srv := fortigatetest.New([]byte(token))
				t.Cleanup(srv.Close)
				return srv.URL(), srv.Client(),
					relay.Material{"credential.fgt_token": []byte(token)},
					relay.TargetConfig{TokenRef: "credential.fgt_token"}, // #nosec G101 -- a credential REFERENCE NAME, not a credential: the relay looks the value up in redeemed material by this key, and the indirection is the point (CWE-798)
					func(t *testing.T, target, _ string) {
						got, ok := srv.Stored(target)
						if !ok {
							t.Fatalf("fortigate stored nothing under %q after a relay deploy", target)
						}
						if !bytes.Equal(got.Certificate, certPEM) {
							t.Fatal("fortigate stored different certificate bytes than the relay deployed")
						}
					}
			},
		},
		{
			connector: "paloalto", target: "trstctl-app",
			start: func(t *testing.T) (string, *http.Client, relay.Material, relay.TargetConfig, func(*testing.T, string, string)) {
				srv := paloaltotest.New([]byte(token))
				t.Cleanup(srv.Close)
				return srv.URL(), srv.Client(),
					relay.Material{"credential.pan_api_key": []byte(token)},
					relay.TargetConfig{APIKeyRef: "credential.pan_api_key"}, // #nosec G101 -- a credential REFERENCE NAME, not a credential: the relay looks the value up in redeemed material by this key, and the indirection is the point (CWE-798)
					func(t *testing.T, target, _ string) {
						obj, ok := srv.Object(target)
						if !ok {
							t.Fatalf("palo alto holds no object %q after a relay deploy", target)
						}
						if !bytes.Equal(bytes.TrimSpace(obj.CertPEM), bytes.TrimSpace(certPEM)) {
							t.Fatal("palo alto stored different certificate bytes than the relay deployed")
						}
					}
			},
		},
		// A59: the cloud certificate stores, driven through the relay against
		// the same doubles their device proofs use.
		{
			connector: "aws-acm", target: "arn:aws:acm:us-east-1:123456789012:certificate/relay-e2e",
			start: func(t *testing.T) (string, *http.Client, relay.Material, relay.TargetConfig, func(*testing.T, string, string)) {
				srv := acmtest.New("AKIDRELAYE2E", "relay-e2e-secret-key")
				t.Cleanup(srv.Close)
				return srv.URL(), srv.Client(),
					relay.Material{"credential.aws_secret": []byte("relay-e2e-secret-key")},
					relay.TargetConfig{Region: "us-east-1", AccessKeyID: "AKIDRELAYE2E", SecretAccessKeyRef: "credential.aws_secret"}, // #nosec G101 -- a credential REFERENCE NAME, not a credential: the relay looks the value up in redeemed material by this key, and the indirection is the point (CWE-798)
					func(t *testing.T, target, _ string) {
						got, ok := srv.Imported(target)
						if !ok {
							t.Fatalf("ACM holds no import for %q after a relay deploy", target)
						}
						// ACM receives the leaf and chain as separate blobs; the
						// connector re-encodes the leaf block, so compare DER.
						want, _ := pem.Decode(certPEM)
						gotBlock, _ := pem.Decode(got.Certificate)
						if want == nil || gotBlock == nil || !bytes.Equal(gotBlock.Bytes, want.Bytes) {
							t.Fatal("ACM imported a different leaf than the relay deployed")
						}
					}
			},
		},
		{
			connector: "azure-keyvault", target: "relay-e2e-web",
			start: func(t *testing.T) (string, *http.Client, relay.Material, relay.TargetConfig, func(*testing.T, string, string)) {
				srv := azurekvtest.New("relay-e2e-azure-token")
				t.Cleanup(srv.Close)
				return srv.URL(), srv.Client(),
					relay.Material{"credential.azure_token": []byte("relay-e2e-azure-token")},
					relay.TargetConfig{BearerTokenRef: "credential.azure_token"}, // #nosec G101 -- a credential REFERENCE NAME, not a credential: the relay looks the value up in redeemed material by this key, and the indirection is the point (CWE-798)
					func(t *testing.T, target, _ string) {
						got, ok := srv.Imported(target)
						if !ok {
							t.Fatalf("Key Vault holds no certificate %q after a relay deploy", target)
						}
						if !bytes.Contains(got.PEM, certPEM) {
							t.Fatal("Key Vault imported a bundle without the certificate the relay deployed")
						}
					}
			},
		},
		{
			connector: "gcp-certificate-manager", target: "relay-e2e",
			start: func(t *testing.T) (string, *http.Client, relay.Material, relay.TargetConfig, func(*testing.T, string, string)) {
				srv := gcpcmtest.New("relay-e2e-gcp-token")
				t.Cleanup(srv.Close)
				return srv.URL(), srv.Client(),
					relay.Material{"credential.gcp_token": []byte("relay-e2e-gcp-token")},
					relay.TargetConfig{Project: "relay-project", Location: "global", BearerTokenRef: "credential.gcp_token", CertificateMapEntry: "web-map/web-entry", PollInterval: "1ms"}, // #nosec G101 -- a credential REFERENCE NAME, not a credential: the relay looks the value up in redeemed material by this key, and the indirection is the point (CWE-798)
					func(t *testing.T, target, fingerprint string) {
						name := connector.DeployedObjectName(target, fingerprint)
						got, ok := srv.Imported(name)
						if !ok {
							t.Fatalf("Certificate Manager holds no certificate %q after a relay deploy", name)
						}
						if !bytes.Equal(got.PEMCertificate, certPEM) {
							t.Fatal("Certificate Manager stored different certificate bytes than the relay deployed")
						}
						if bound := srv.MapEntry("web-map/web-entry"); len(bound) != 1 || !strings.HasSuffix(bound[0], "/certificates/"+name) {
							t.Fatalf("map entry after a relay deploy = %v, want %q", bound, name)
						}
					}
			},
		},
	}

	// Every family the relay ADVERTISES must appear here. A family added to
	// RelayConnectorKinds without a case would otherwise ship an execution path
	// nothing has ever driven — which is the exact condition this file exists
	// to end.
	covered := map[string]bool{}
	for _, tc := range cases {
		covered[tc.connector] = true
	}
	for _, kind := range relay.RelayConnectorKinds() {
		if !covered[kind] {
			t.Errorf("the relay advertises %q and no test drives a deploy through it to a device",
				kind)
		}
	}

	// The fingerprint the control plane would put on the intent. Computed from
	// the certificate rather than invented, because the appliance connectors
	// name the object they upload after it — a made-up value would still pass
	// while proving nothing about the naming a rollback later depends on.
	fingerprint := connector.CertificateFingerprint(certPEM)
	for _, tc := range cases {
		t.Run(tc.connector, func(t *testing.T) {
			url, client, material, cfg, verify := tc.start(t)
			cfg.Endpoint = url
			material["credential.cert_pem"] = certPEM
			material["credential.key_pem"] = keyPEM

			raw, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := relay.Execute(context.Background(), client, relay.DeployIntent{
				Connector:    tc.connector,
				Target:       tc.target,
				Fingerprint:  fingerprint,
				TargetConfig: raw,
			}, material); err != nil {
				t.Fatalf("relay deploy to %s: %v", tc.connector, err)
			}
			verify(t, tc.target, fingerprint)
		})
	}
}

// A relay deploy must refuse before touching the device when the credential it
// needs was not redeemed for this attempt.
//
// The device proofs cannot cover this: they construct the connector with the
// password in hand. Reference resolution is relay-only code, and a relay that
// silently deployed with an empty password would either fail confusingly or —
// against an appliance that does not enforce auth — succeed, which is worse.
func TestARelayDeployWithoutItsRedeemedCredentialNeverReachesTheDevice(t *testing.T) {
	srv := kemptest.New([]byte("appliance-token"), "vs-payments-443")
	t.Cleanup(srv.Close)

	cfg, err := json.Marshal(relay.TargetConfig{Endpoint: srv.URL(), TokenRef: "credential.kemp_token"}) // #nosec G101 -- a credential REFERENCE NAME, not a credential: the relay looks the value up in redeemed material by this key, and the indirection is the point (CWE-798)
	if err != nil {
		t.Fatal(err)
	}
	// Cert and key present, the appliance token missing — the shape a partial
	// redemption produces.
	_, err = relay.Execute(context.Background(), srv.Client(), relay.DeployIntent{
		Connector: "kemp", Target: "vs-payments-443", Fingerprint: connector.CertificateFingerprint([]byte(testCertPEM)), TargetConfig: cfg,
	}, relay.Material{
		"credential.cert_pem": []byte(testCertPEM),
		"credential.key_pem":  []byte(testKeyPEM),
	})
	if err == nil {
		t.Fatal("the relay deployed with an unredeemed appliance token")
	}
	if certificates, bindings := srv.ObjectCounts(); certificates != 0 || bindings != 0 {
		t.Fatalf("the appliance was touched despite the refusal: certificates=%d bindings=%d",
			certificates, bindings)
	}
}

// F5 HA-peer sync through the relay (epic E1): a deploy with a peer endpoint
// configured must reach BOTH BIG-IPs. An F5 pair keeps certificate objects in
// separate stores, so a relay that updated only the active node would report
// success while the standby served the old certificate until a failover. This
// drives relay.Execute against two device doubles and confirms both hold the
// deployed certificate.
func TestARelayF5DeployReachesBothHAPeers(t *testing.T) {
	certPEM := []byte(testCertPEM)
	const (
		user = "svc-trstctl"
		pass = "appliance-secret"
	)
	active := f5test.New(user, pass, "clientssl-app")
	t.Cleanup(active.Close)
	standby := f5test.New(user, pass, "clientssl-app")
	t.Cleanup(standby.Close)

	cfg, err := json.Marshal(relay.TargetConfig{ // #nosec G101 -- credential REFERENCE NAMES, not credentials: the relay looks values up in redeemed material by these keys (CWE-798)
		Endpoint:         active.URL(),
		PeerEndpoint:     standby.URL(),
		Username:         user,
		PasswordRef:      "credential.f5_password",
		ClientSSLProfile: "clientssl-app",
	})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := connector.CertificateFingerprint(certPEM)
	if _, err := relay.Execute(context.Background(), active.Client(), relay.DeployIntent{
		Connector:    "f5",
		Target:       "app",
		Fingerprint:  fingerprint,
		TargetConfig: cfg,
	}, relay.Material{
		"credential.f5_password": []byte(pass),
		"credential.cert_pem":    certPEM,
		"credential.key_pem":     []byte(testKeyPEM),
	}); err != nil {
		t.Fatalf("relay HA deploy: %v", err)
	}

	base := connector.DeployedObjectName("clientssl-app", fingerprint)
	for name, srv := range map[string]*f5test.Server{"active": active, "standby": standby} {
		got, ok := srv.Uploaded(base + ".crt")
		if !ok || !bytes.Equal(got, certPEM) {
			t.Fatalf("%s BIG-IP does not hold the deployed certificate at %s.crt (ok=%v); a relay HA "+
				"deploy that skips a peer is the defect this gate closes", name, base, ok)
		}
	}
}

// A61: an Envoy target that declares vantage network is driven by the relay
// against its remote SDS endpoint, through the same connector the host agent
// uses co-resident; without the declaration the relay refuses it before any
// I/O, because that target belongs to a host agent.
func TestARelayDeployReachesARemoteEnvoyOnlyWhenTheTargetDeclaresIt(t *testing.T) {
	// A real certificate and its key: the Palo Alto connector reads the chain and
	// matches the key before it sends either.
	certPEM, keyPEM, _ := hostTestCredential(t)
	sds := envoytest.New()
	t.Cleanup(sds.Close)
	fingerprint := connector.CertificateFingerprint(certPEM)
	material := relay.Material{"credential.cert_pem": certPEM, "credential.key_pem": keyPEM}

	undeclared, err := json.Marshal(relay.TargetConfig{Endpoint: sds.URL(), SecretName: "server_cert"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := relay.Execute(context.Background(), sds.Client(), relay.DeployIntent{
		Connector: "envoy", Target: "edge/envoy", Fingerprint: fingerprint, TargetConfig: undeclared,
	}, material); err == nil || !strings.Contains(err.Error(), "not relay-executable") {
		t.Fatalf("relay deploy to an envoy target without vantage network = %v, want a refusal", err)
	}
	if sds.Puts() != 0 || len(sds.Paths()) != 0 {
		t.Fatalf("the refused deploy reached the SDS endpoint: puts=%d paths=%v", sds.Puts(), sds.Paths())
	}

	declared, err := json.Marshal(relay.TargetConfig{Endpoint: sds.URL(), SecretName: "server_cert", Vantage: "network"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := relay.Execute(context.Background(), sds.Client(), relay.DeployIntent{
		Connector: "envoy", Target: "edge/envoy", Fingerprint: fingerprint, TargetConfig: declared,
	}, material); err != nil {
		t.Fatalf("relay deploy to a declared remote envoy: %v", err)
	}
	got, ok := sds.Secret("server_cert")
	if !ok || !bytes.Equal(got.CertPEM, certPEM) || got.Fingerprint != fingerprint {
		t.Fatalf("remote SDS holds %+v ok=%v, want the deployed certificate", got, ok)
	}
	plan, err := relay.DryRun(context.Background(), sds.Client(), relay.DeployIntent{
		Connector: "envoy", Target: "edge/envoy", TargetConfig: declared,
	}, material)
	if err != nil || !plan.Ready {
		t.Fatalf("dry-run for a declared remote envoy = %+v %v, want ready", plan, err)
	}
}
