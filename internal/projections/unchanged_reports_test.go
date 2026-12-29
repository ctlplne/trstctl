// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/plugincensus"
	"trstctl.com/trstctl/internal/revcacheposture"
	"trstctl.com/trstctl/internal/sshtrustrollout"
)

// heartbeatMoves are the parts of a heartbeat that move with every one of them and so say
// nothing about the agent. Everything else is something an agent says: a change of it is
// recorded in the event log at once.
//
// A new field of a heartbeat has to be put in one of the two lists. In the wrong one,
// either a change goes unrecorded for a day, or every agent writes an event every 30
// seconds for good.
var heartbeatMoves = []string{
	"agent_time_unix_ms",
	"workload_api_svids",
	"enrollment_proxy.upstream_failures",
	"enrollment_proxy.forwarded_requests",
	"enrollment_proxy.refused_requests",
	"enrollment_proxy.last_forwarded_at",
	"enrollment_proxy.last_failover_at",
	"relay_plugins.issued_at_unix",
	"relay_plugins.signature",
	"relay_plugins.statement",
	"revocation_caches.entries.cached_responses",
	"revocation_caches.entries.this_update_unix",
	"revocation_caches.entries.next_update_unix",
	"revocation_caches.entries.last_validated_at_unix",
	"revocation_caches.entries.served_requests",
	"revocation_caches.entries.refused_requests",
	"revocation_caches.issued_at_unix",
	"revocation_caches.signature",
	"revocation_caches.statement",
	"ssh_krl.receipt.checked_at_unix",
	"ssh_krl.issued_at_unix",
	"ssh_krl.signature",
	"ssh_krl.statement",
}

var heartbeatSays = []string{
	"id", "agent", "version", "status", "cert_serial", "roles", "workload_api_served",
	"enrollment_proxy.serving", "enrollment_proxy.segment", "enrollment_proxy.public_url",
	"enrollment_proxy.healthy_upstreams", "enrollment_proxy.unhealthy_upstreams", "enrollment_proxy.unknown_upstreams",
	"relay_plugins.plugins.name", "relay_plugins.plugins.digest", "relay_plugins.plugins.publisher",
	"relay_plugins.plugins.execution_context", "relay_plugins.plugins.grants", "relay_plugins.plugins.module",
	"relay_plugins.signer_fingerprint",
	"revocation_caches.entries.cache_id", "revocation_caches.entries.segment", "revocation_caches.entries.protocol",
	"revocation_caches.entries.issuer_fingerprint", "revocation_caches.entries.local_path", "revocation_caches.entries.status",
	"revocation_caches.entries.detail_code", "revocation_caches.entries.fresh", "revocation_caches.entries.signature_verified",
	"revocation_caches.signer_fingerprint",
	"executors.ssh_trust.enabled", "executors.ssh_trust.confirmed", "executors.ssh_trust.ca_fingerprint",
	"executors.ssh_trust.policy_digest", "executors.ssh_trust.issue_code",
	"executors.version", "executors.kinds.kind", "executors.kinds.connectors", "executors.kinds.missing_flags",
	"executors.host_tls_probe", "executors.host_profile_error", "executors.host_roots", "executors.pending_report_error",
	"executors.relay_ca_bundle.sha256", "executors.relay_ca_bundle.loaded_at", "executors.relay_ca_bundle.error",
	"executors.relay_egress.restricted", "executors.relay_egress.allow", "executors.relay_egress.truncated",
	"ssh_krl.receipt.krl_tenant_id", "ssh_krl.receipt.installed_version", "ssh_krl.receipt.installed_sha256",
	"ssh_krl.receipt.outcome", "ssh_krl.receipt.fetched_version", "ssh_krl.receipt.fetched_sha256",
	"ssh_krl.receipt.dropped_serials", "ssh_krl.receipt.dropped_key_ids", "ssh_krl.receipt.dropped_keys",
	"ssh_krl.receipt.dropped_key_hashes", "ssh_krl.receipt.installed_at_unix", "ssh_krl.receipt.poll_every_seconds",
	"ssh_krl.signer_fingerprint",
}

// fullHeartbeat has every report an agent can send, each with one entry.
func fullHeartbeat() AgentHeartbeat {
	served, issued := true, int64(3)
	forwarded := time.Date(2026, 12, 23, 1, 2, 3, 0, time.UTC)
	return AgentHeartbeat{
		ID: "id", Agent: "edge-1", Version: "1", Status: "active", CertSerial: "01", Roles: []string{"host"},
		WorkloadAPIServed: &served, WorkloadAPISVIDs: &issued,
		EnrollmentProxy:  &EnrollmentProxyReport{LastForwardedAt: &forwarded, LastFailoverAt: &forwarded},
		RelayPlugins:     &AgentRelayPluginCensus{Plugins: []plugincensus.Entry{{Module: &plugincensus.Module{}}}, Signature: []byte("s")},
		RevocationCaches: &AgentRevocationCachePosture{Entries: []revcacheposture.Entry{{}}, Signature: []byte("s")},
		Executors: &AgentExecutorCensus{
			SSHTrust: &sshtrustrollout.Readiness{}, Kinds: []AgentExecutorKind{{Connectors: []string{"nginx"}, MissingFlags: []string{"f"}}},
			RelayCABundle: &AgentRelayCABundle{LoadedAt: forwarded}, RelayEgress: &AgentRelayEgress{Allow: []string{"10.0.0.0/8"}}, HostRoots: []string{"/etc/ssl"},
		},
		SSHKRL:             &AgentSSHKRLReceipt{Signature: []byte("s")},
		AgentTimeUnixMilli: 1,
	}
}

func heartbeatDigest(t *testing.T, heartbeat AgentHeartbeat) string {
	t.Helper()
	wire, err := json.Marshal(heartbeat)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := AgentHeartbeatDigest(wire)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func TestAgentHeartbeatDigestLeavesOutOnlyWhatMovesWithEveryHeartbeat(t *testing.T) {
	moves, says := map[string]bool{}, map[string]bool{}
	for _, name := range heartbeatMoves {
		moves[name] = true
	}
	for _, name := range heartbeatSays {
		says[name] = true
	}
	before := heartbeatDigest(t, fullHeartbeat())
	seen := map[string]bool{}
	for _, name := range heartbeatLeaves(reflect.TypeFor[AgentHeartbeat](), "") {
		seen[name] = true
		if moves[name] == says[name] {
			t.Errorf("heartbeat field %s must be in exactly one of heartbeatMoves and heartbeatSays", name)
			continue
		}
		changed := fullHeartbeat()
		giveAnotherValue(t, reflect.ValueOf(&changed).Elem(), strings.Split(name, "."))
		if got := heartbeatDigest(t, changed) != before; got != says[name] {
			t.Errorf("a change of %s changes the digest: %v, want %v", name, got, says[name])
		}
	}
	for name := range moves {
		if !seen[name] {
			t.Errorf("heartbeatMoves names %s, which a heartbeat does not have", name)
		}
	}
	for name := range says {
		if !seen[name] {
			t.Errorf("heartbeatSays names %s, which a heartbeat does not have", name)
		}
	}
}

// heartbeatLeaves names every field of a heartbeat by its JSON path. Lists of values, and
// what a loaded connector module says of itself, count as one field.
func heartbeatLeaves(typ reflect.Type, prefix string) []string {
	for typ.Kind() == reflect.Pointer || (typ.Kind() == reflect.Slice && typ.Elem().Kind() == reflect.Struct) {
		typ = typ.Elem()
	}
	name := strings.TrimSuffix(prefix, ".")
	if typ.Kind() != reflect.Struct || typ == reflect.TypeFor[time.Time]() || typ == reflect.TypeFor[plugincensus.Module]() || strings.HasSuffix(name, ".grants") {
		return []string{name}
	}
	var out []string
	for i := range typ.NumField() {
		out = append(out, heartbeatLeaves(typ.Field(i).Type, prefix+jsonName(typ.Field(i))+".")...)
	}
	sort.Strings(out)
	return out
}

func jsonName(field reflect.StructField) string {
	name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
	return name
}

// giveAnotherValue changes the field at path.
func giveAnotherValue(t *testing.T, value reflect.Value, path []string) {
	t.Helper()
	for value.Kind() == reflect.Pointer {
		value = value.Elem()
	}
	if value.Kind() == reflect.Slice && value.Type().Elem().Kind() == reflect.Struct && len(path) > 0 {
		value = value.Index(0)
	}
	if len(path) > 0 {
		for i := range value.NumField() {
			if jsonName(value.Type().Field(i)) == path[0] {
				giveAnotherValue(t, value.Field(i), path[1:])
				return
			}
		}
		t.Fatalf("no field %v", path)
	}
	switch into := value.Addr().Interface().(type) {
	case *time.Time:
		*into = into.Add(time.Minute)
		return
	case *plugincensus.Module:
		into.State = "changed"
		return
	case *[]string:
		*into = append(*into, "changed")
		return
	case *[]plugincensus.Grant:
		*into = append(*into, plugincensus.Grant{})
		return
	case *[]byte:
		*into = []byte("changed")
		return
	}
	switch value.Kind() {
	case reflect.String:
		value.SetString(value.String() + "changed")
	case reflect.Bool:
		value.SetBool(!value.Bool())
	case reflect.Int, reflect.Int64:
		value.SetInt(value.Int() + 1)
	case reflect.Uint64:
		value.SetUint(value.Uint() + 1)
	default:
		t.Fatalf("no way to change a %s", value.Type())
	}
}

func TestKubernetesPostureDigestLeavesOutOnlyTheReportID(t *testing.T) {
	report := KubernetesControllerPostureReported{
		ReportID: "r1", AgentID: "a", ClusterID: "c", ReconcileIntervalSeconds: 30,
		CertificateSigning: KubernetesPostureSection{Complete: true, Resources: []KubernetesPostureResource{{Name: "csr", ResourceVersion: "1"}}},
	}
	digest := func(change func(*KubernetesControllerPostureReported)) string {
		t.Helper()
		changed := report
		changed.CertificateSigning.Resources = append([]KubernetesPostureResource(nil), report.CertificateSigning.Resources...)
		change(&changed)
		got, err := KubernetesPostureDigest(changed)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	same := digest(func(*KubernetesControllerPostureReported) {})
	if digest(func(r *KubernetesControllerPostureReported) { r.ReportID = "r2" }) != same {
		t.Error("a new report ID alone changes the digest")
	}
	for what, change := range map[string]func(*KubernetesControllerPostureReported){
		"the reporting agent": func(r *KubernetesControllerPostureReported) { r.AgentID = "b" },
		"the interval":        func(r *KubernetesControllerPostureReported) { r.ReconcileIntervalSeconds = 60 },
		"an object's version": func(r *KubernetesControllerPostureReported) { r.CertificateSigning.Resources[0].ResourceVersion = "2" },
		"a new section":       func(r *KubernetesControllerPostureReported) { r.CertificateRequests = &KubernetesPostureSection{} },
	} {
		if digest(change) == same {
			t.Errorf("a change of %s does not change the digest", what)
		}
	}
}
