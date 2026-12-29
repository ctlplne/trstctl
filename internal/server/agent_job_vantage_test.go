// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	agentrelay "trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

func TestClaimRoleGateMatchesShippedAgentJobs(t *testing.T) {
	for _, shipped := range agentrelay.ShippedJobKinds() {
		if len(shipped.Roles) == 0 {
			t.Errorf("shipped job %s has no certificate-role grant", shipped.Kind)
		}
		for _, role := range []string{mtls.AgentRoleHost, mtls.AgentRoleNetwork} {
			if got, want := agentRolePermitsKind([]string{role}, shipped.Kind), slices.Contains(shipped.Roles, role); got != want {
				t.Errorf("claim gate for %s with role %s = %t, shipped agent declares %t", shipped.Kind, role, got, want)
			}
		}
	}
	if agentRolePermitsKind([]string{mtls.AgentRoleHost, mtls.AgentRoleNetwork}, "unknown.job") {
		t.Fatal("unknown job kind must fail closed")
	}
}

// TestVantageCensusCoversEveryShippedConnector: a connector that can be enabled
// in production must have a hand-written vantage answer. The census switch has a
// fail-closed default, so this test exists to make "we forgot to classify it"
// a build-time conversation instead of a silently control-plane-bound connector.
func TestVantageCensusCoversEveryShippedConnector(t *testing.T) {
	// The full production set, from nativeConnectorFactory's arms.
	shipped := []string{
		"nginx", "apache", "caddy", "iis", "haproxy", "postfix", "traefik",
		"java-keystore", "postgresql", "mysql", "rabbitmq", "elasticsearch", "tomcat",
		"files", "envoy", "f5", "netscaler", "a10", "kemp", "cisco", "fortigate",
		"paloalto", "aws-acm", "azure-keyvault", "gcp-certificate-manager", "k8s_secret",
	}
	explicit := map[string]connector.TargetVantage{
		// Host services: the connector mutates the machine's files and reloads
		// its services; the executor belongs on the machine.
		"nginx": connector.VantageHostAgent, "apache": connector.VantageHostAgent,
		"caddy": connector.VantageHostAgent, "iis": connector.VantageHostAgent,
		"haproxy": connector.VantageHostAgent, "postfix": connector.VantageHostAgent,
		"traefik": connector.VantageHostAgent, "java-keystore": connector.VantageHostAgent,
		"postgresql": connector.VantageHostAgent, "mysql": connector.VantageHostAgent,
		"rabbitmq": connector.VantageHostAgent, "elasticsearch": connector.VantageHostAgent,
		"tomcat": connector.VantageHostAgent, "files": connector.VantageHostAgent,
		// envoy is HTTP-driven but its admin/SDS surface binds loopback in the
		// deployments we ship for — transport does not decide vantage.
		"envoy": connector.VantageHostAgent,
		// The in-cluster agent writes the Secret an Ingress or Gateway names; the
		// key is generated in the cluster it serves.
		"k8s_secret": connector.VantageHostAgent,
		// Appliances that cannot host an agent: relay work.
		"f5": connector.VantageNetworkRelay, "netscaler": connector.VantageNetworkRelay,
		"a10": connector.VantageNetworkRelay, "kemp": connector.VantageNetworkRelay,
		"cisco": connector.VantageNetworkRelay, "fortigate": connector.VantageNetworkRelay,
		"paloalto": connector.VantageNetworkRelay,
		// Cloud certificate stores: reached over their management APIs from
		// inside the segment a relay sits in (A59). ControlPlaneCarriesNatively
		// keeps the control plane's egress-guarded client as their executor
		// where a tenant has no relay enrolled.
		"aws-acm": connector.VantageNetworkRelay, "azure-keyvault": connector.VantageNetworkRelay,
		"gcp-certificate-manager": connector.VantageNetworkRelay,
	}
	for _, name := range shipped {
		want, declared := explicit[name]
		if !declared {
			t.Errorf("shipped connector %q has no expected vantage in this test — classify it deliberately", name)
			continue
		}
		if got := nativeConnectorVantage(name); got != want {
			t.Errorf("nativeConnectorVantage(%q) = %q, want %q", name, got, want)
		}
	}
	if got := nativeConnectorVantage("some-future-connector"); got != connector.VantageControlPlane {
		t.Errorf("unlisted connector classifies as %q, want the fail-closed control_plane", got)
	}

	// A host stamp is now an unconditional control-plane refusal. Therefore the
	// production census and the agent binary's constructors must be the SAME
	// set; an extra name on either side strands work or permits a split-brain
	// executor. Derive both sides so a new family fails this guard automatically.
	var classifiedHost []string
	for _, name := range shipped {
		if nativeConnectorVantage(name) == connector.VantageHostAgent {
			classifiedHost = append(classifiedHost, name)
		}
	}
	slices.Sort(classifiedHost)
	hostExecutable := agentrelay.HostConnectorKinds()
	slices.Sort(hostExecutable)
	if !slices.Equal(classifiedHost, hostExecutable) {
		t.Fatalf("host-vantage census = %v, agent constructors = %v; every refused family needs a shipped executor", classifiedHost, hostExecutable)
	}
}

// TestSideEffectRoleClassifier drives the classifier the enqueue paths share:
// the connector name in the raw payload decides the row's claim demand, and
// anything unreadable fails closed to never-claimable.
func TestSideEffectRoleClassifier(t *testing.T) {
	registry := connector.NewRegistry()
	for name, vantage := range map[string]connector.TargetVantage{
		"nginx": connector.VantageHostAgent,
		"f5":    connector.VantageNetworkRelay,
		"acm":   connector.VantageControlPlane,
	} {
		if err := registry.RegisterFactory(name, func(_ context.Context, _ connector.DeployPayload) (connector.Connector, connector.Ops, func(), error) {
			return nil, nil, func() {}, nil
		}); err != nil {
			t.Fatalf("register %s: %v", name, err)
		}
		if err := registry.DeclareTargetVantage(name, vantage); err != nil {
			t.Fatalf("declare %s: %v", name, err)
		}
	}
	classifyWith := connectorSideEffectRoleClassifier(registry, fakeRelayPluginCarrier{"partner": true})
	classify := func(destination string, payload []byte) string {
		return classifyWith(context.Background(), "tenant-a", destination, payload)
	}

	payload := func(name string) []byte {
		b, err := json.Marshal(connector.DeployPayload{Connector: name, Target: "t"})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	payloadWithConfig := func(name, cfg string) []byte {
		b, err := json.Marshal(connector.DeployPayload{Connector: name, Target: "t", TargetConfig: json.RawMessage(cfg)})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	cases := []struct {
		destination string
		payload     []byte
		want        string
	}{
		{"connector.deploy", payload("nginx"), "host"},
		{"connector.deploy", payload("f5"), "network"},
		{"connector.deploy", payload("acm"), "control_plane"},
		// A61: an envoy target that declares the relay is network work; an
		// impermissible declaration leaves the family answer standing.
		{"connector.deploy", payloadWithConfig("envoy", `{"endpoint":"https://sds.remote:9901","secret_name":"s","vantage":"network"}`), "network"},
		{"connector.deploy", payloadWithConfig("nginx", `{"vantage":"network"}`), "host"},
		// Undeclared connector: fail closed, stays with the control plane.
		{"connector.deploy", payload("mystery"), "control_plane"},
		// A63: a plugin a network relay reported carrying is relay work; a
		// rollback for it is not (plugins cannot roll back).
		{"connector.deploy", payload("partner"), "network"},
		{"connector.test", payload("partner"), "network"},
		{"connector.rollback", payload("partner"), "control_plane"},
		// Unreadable payload: if the control plane cannot tell what a deploy is,
		// it must not hand it to an agent.
		{"connector.deploy", []byte("not json"), "control_plane"},
		{"connector.rollback", payload("f5"), "network"},
		// Non-connector destinations carry no per-row demand.
		{"ca.issue", payload("nginx"), ""},
		{"endpoint.verify", []byte(`{}`), ""},
	}
	for _, tc := range cases {
		if got := classify(tc.destination, tc.payload); got != tc.want {
			t.Errorf("classify(%s, %.20q) = %q, want %q", tc.destination, tc.payload, got, tc.want)
		}
	}
}

// fakeRelayPluginCarrier answers the relay plugin census question from a map.
type fakeRelayPluginCarrier map[string]bool

func (f fakeRelayPluginCarrier) TenantNetworkRelayCarriesPlugin(_ context.Context, _, name string) (bool, error) {
	return f[name], nil
}
