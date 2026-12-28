// SPDX-License-Identifier: LicenseRef-trstctl-EE

package appliancehsm_test

import (
	"encoding/json"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	_ "trstctl.com/trstctl/ee"
	"trstctl.com/trstctl/ee/appliancehsm"
	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/eventstest/serving"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

var databases = serving.Databases{ExtraMigrations: []fs.FS{appliancehsm.MigrationsFS()}}

func TestMain(m *testing.M) { os.Exit(databases.Run(m)) }

type control struct {
	t       *testing.T
	s       *appliancehsm.Service
	st      *store.Store
	tenant  string
	target  store.DeploymentTarget
	now     time.Time
	mode    license.Mode
	project func()
}

func newControl(t *testing.T) *control {
	t.Helper()
	st := databases.Open(t)
	source := serving.NewLocalSource(t, st, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	log, _ := source.Open(t, projections.WithEventProjection(appliancehsm.NewProjection(st)))
	c := &control{t: t, st: st, tenant: uuid.NewString(), now: time.Now().UTC(), mode: license.ModeEnabled}
	outbox := orchestrator.NewOutbox(st)
	orch := orchestrator.NewOrchestrator(log, st, outbox)
	if err := orch.RegisterTenant(t.Context(), c.tenant, "hsm", "register-"+c.tenant); err != nil {
		t.Fatal(err)
	}
	agent := uuid.NewString()
	if err := st.UpsertAgent(t.Context(), store.Agent{ID: agent, TenantID: c.tenant, Name: "relay-1", Status: "active",
		Roles: []string{"network"}, LastSeenAt: &c.now}); err != nil {
		t.Fatal(err)
	}
	cfg, _ := json.Marshal(map[string]any{"endpoint": "https://bigip.example.internal", "client_ssl_profile": "vip-ssl", "username": "svc",
		"password_ref": "secret://connectors/f5", "required_agent_id": agent, "key_storage": "network_hsm", "hsm_vendor": "luna", "hsm_overlap_days": 2})
	target, err := orch.UpsertDeploymentTarget(t.Context(), c.tenant, store.DeploymentTarget{Name: "shop-vip", Type: "f5", Config: cfg,
		Enabled: true, EnabledSet: true})
	if err != nil {
		t.Fatal(err)
	}
	c.target = target
	c.s = &appliancehsm.Service{Store: st, Log: log, Outbox: outbox, Mode: func() license.Mode { return c.mode },
		Ends: func() (time.Time, bool) { return c.now.Add(400 * 24 * time.Hour), true }, Now: func() time.Time { return c.now }}
	return c
}

func (c *control) plan(job connector.HSMResult) *connector.HSMPlan {
	c.t.Helper()
	job.TargetID = c.target.ID
	plan, err := c.s.JobPlan(c.t.Context(), c.tenant, job, c.target.Config)
	if err != nil {
		c.t.Fatal(err)
	}
	return plan
}

func (c *control) reported(job connector.HSMResult) {
	c.t.Helper()
	job.TargetID = c.target.ID
	if err := c.s.Reported(c.t.Context(), c.tenant, job); err != nil {
		c.t.Fatal(err)
	}
}

func (c *control) states() map[string]string {
	c.t.Helper()
	keys, err := c.s.Keys(c.t.Context(), c.tenant)
	if err != nil {
		c.t.Fatal(err)
	}
	out := map[string]string{}
	for _, k := range keys {
		out[k.KeyObject] = k.State
	}
	return out
}

// removals are the queued removal jobs.
func (c *control) removals() []string {
	c.t.Helper()
	rows, err := c.st.SystemPool().Query(c.t.Context(),
		`SELECT idempotency_key FROM outbox WHERE tenant_id = $1 AND destination = $2 ORDER BY id`, c.tenant, connector.ApplianceHSMRemoveKind)
	if err != nil {
		c.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			c.t.Fatal(err)
		}
		out = append(out, key)
	}
	return out
}

func (c *control) sweep() {
	c.t.Helper()
	if err := c.s.Sweep(c.t.Context()); err != nil {
		c.t.Fatal(err)
	}
}

func made(key, cert string) *connector.HSMObjects {
	return &connector.HSMObjects{Key: key, Cert: cert, KeyID: "0123456789abcdef0123456789abcdef", Storage: "nethsm"}
}

func TestTheRecordOfAKeyFromRenewalToRollbackAndRemoval(t *testing.T) {
	c := newControl(t)
	one, two := connector.ApplianceKeyObjectName(c.target.ID, 1)+".key", connector.ApplianceKeyObjectName(c.target.ID, 2)+".key"
	if p := c.plan(connector.HSMResult{JobKind: relay.KindEndpointRenew, JobKey: "job-1", JobID: 1}); p == nil || p.Vendor != "luna" || p.Key != "rsa-2048" {
		t.Fatalf("plan = %+v", p)
	}
	c.reported(connector.HSMResult{JobKind: relay.KindEndpointRenew, JobKey: "job-1", JobID: 1, Attempt: 1, Outcome: "verified", Fingerprint: "aaaaaaaaaaaa1111",
		Report: connector.HSMReport{Made: made(one, "vip-ssl-aaaaaaaaaaaa.crt"), Bound: true,
			Previous: &connector.HSMObjects{Key: "old.key", Cert: "old.crt", Storage: "software"}}})
	c.plan(connector.HSMResult{JobKind: relay.KindEndpointRenew, JobKey: "job-2", JobID: 2})
	c.reported(connector.HSMResult{JobKind: relay.KindEndpointRenew, JobKey: "job-2", JobID: 2, Attempt: 1, Outcome: "verified", Fingerprint: "bbbbbbbbbbbb2222",
		Report: connector.HSMReport{Made: made(two, "vip-ssl-bbbbbbbbbbbb.crt"), Bound: true,
			Previous: &connector.HSMObjects{Key: one, Cert: "vip-ssl-aaaaaaaaaaaa.crt", Storage: "nethsm"}}})
	if got := c.states(); got[one] != appliancehsm.StateKept || got[two] != appliancehsm.StateInUse {
		t.Fatalf("states = %v", got)
	}
	keys, _ := c.s.Keys(t.Context(), c.tenant)
	for _, k := range keys {
		if !strings.HasPrefix(k.Custody, "made in the HSM of the BIG-IP, never left it; read from the device on ") {
			t.Errorf("custody of %s = %q", k.KeyObject, k.Custody)
		}
	}

	// A rollback binds what the slot served before the certificate it undoes.
	back := c.plan(connector.HSMResult{JobKind: relay.KindConnectorRollback, JobKey: "back", Fingerprint: "bbbbbbbbbbbb2222",
		PredecessorFingerprint: "aaaaaaaaaaaa1111"})
	if back.Rollback == nil || back.Rollback.Key != one || back.Rollback.Cert != "vip-ssl-aaaaaaaaaaaa.crt" {
		t.Fatalf("rollback plan = %+v", back.Rollback)
	}

	// Within the overlap nothing is removed; after it the old key is asked for.
	c.sweep()
	if got := c.removals(); len(got) != 0 {
		t.Fatalf("removal queued within the overlap: %v", got)
	}
	c.now = c.now.Add(49 * time.Hour)
	c.sweep()
	c.sweep()
	queued := c.removals()
	if len(queued) != 1 {
		t.Fatalf("removals = %v", queued)
	}
	plan := c.plan(connector.HSMResult{JobKind: connector.ApplianceHSMRemoveKind, JobKey: queued[0]})
	if len(plan.Remove) != 1 || plan.Remove[0].Key != one || plan.Remove[0].KeyID == "" {
		t.Fatalf("remove plan = %+v", plan.Remove)
	}
	c.reported(connector.HSMResult{JobKind: connector.ApplianceHSMRemoveKind, JobKey: queued[0], Attempt: 1, Outcome: "executed",
		Report: connector.HSMReport{Remained: []connector.HSMObjects{plan.Remove[0]}}})
	if got := c.states(); got[one] != appliancehsm.StateRemains {
		t.Fatalf("states = %v", got)
	}
	if _, err := c.s.MarkRemoved(t.Context(), c.tenant, c.target.ID, two, "alex"); err == nil {
		t.Fatal("a key in service was marked as removed from the HSM")
	}
	k, err := c.s.MarkRemoved(t.Context(), c.tenant, c.target.ID, one, "alex")
	if err != nil || k.State != appliancehsm.StateCleared || k.MarkedBy != "alex" {
		t.Fatalf("marked = %+v, %v", k, err)
	}
}

func TestAKeyOfAJobThatWillNotRunAgainIsRemovedAndALapsedLicenseStartsNothing(t *testing.T) {
	c := newControl(t)
	c.plan(connector.HSMResult{JobKind: relay.KindEndpointRenew, JobKey: "stopped", JobID: 7})
	// The job is gone from the queue and never reported: its key is asked for.
	c.sweep()
	if got := c.removals(); len(got) != 1 {
		t.Fatalf("removals = %v", got)
	}

	c.mode = license.ModeReadOnly
	if p := c.plan(connector.HSMResult{JobKind: relay.KindEndpointRenew, JobKey: "late", JobID: 8}); p != nil {
		t.Fatalf("a lapsed license planned a renewal: %+v", p)
	}
	if p := c.plan(connector.HSMResult{JobKind: relay.KindConnectorTest, JobKey: "test"}); p != nil {
		t.Fatalf("a lapsed license planned a preview: %+v", p)
	}
	for _, kind := range []string{relay.KindConnectorRollback, connector.ApplianceHSMRemoveKind} {
		if p := c.plan(connector.HSMResult{JobKind: kind, JobKey: "back"}); p == nil {
			t.Fatalf("a lapsed license takes nothing back: %s", kind)
		}
	}
	block, err := c.s.Gate(t.Context(), c.tenant, c.target)
	if err != nil || block.Code != store.BlockApplianceHSM || !strings.Contains(block.Reason, "license has ended") {
		t.Fatalf("gate = %+v, %v", block, err)
	}
	if err := c.s.ValidateDestination("f5", c.target.Config); err == nil {
		t.Fatal("a lapsed license saves a new destination")
	}
}

func TestSettingsOutsideTheTableAreRefused(t *testing.T) {
	s := &appliancehsm.Service{}
	for config, says := range map[string]string{
		`{"key_storage":"card"}`:        "onboard_hsm",
		`{"key_storage":"network_hsm"}`: "hsm_vendor",
		`{"key_storage":"network_hsm","hsm_vendor":"nshield","hsm_key_type":"ecdsa-p256"}`:                                               "ECDSA is refused",
		`{"key_storage":"network_hsm","hsm_vendor":"dpod","hsm_key_type":"ecdsa-p256"}`:                                                  "ECDSA is refused",
		`{"key_storage":"network_hsm","hsm_vendor":"azure","hsm_key_type":"ecdsa-p384"}`:                                                 "secp384r1",
		`{"key_storage":"network_hsm","hsm_vendor":"luna","hsm_partition":"p1"}`:                                                         "hsm_device_commands",
		`{"key_storage":"network_hsm","hsm_vendor":"luna","hsm_partition":"p1; rm","hsm_device_commands":true}`:                          "partition name",
		`{"key_storage":"network_hsm","hsm_vendor":"ibm","peer_endpoint":"https://b","hsm_device_group":"g","hsm_device_commands":true}`: "pair is refused",
		`{"key_storage":"onboard_hsm","peer_endpoint":"https://b","hsm_device_group":"g"}`:                                               "hsm_device_commands",
		`{"key_storage":"onboard_hsm","peer_endpoint":"https://b","hsm_device_commands":true}`:                                           "hsm_device_group",
		`{"key_storage":"onboard_hsm","hsm_key_type":"rsa-1024"}`:                                                                        "not offered",
		`{"key_storage":"onboard_hsm","hsm_overlap_days":0}`:                                                                             "1 to 365",
		`{"key_storage":"onboard_hsm","key_generation":"appliance"}`:                                                                     "key_generation",
	} {
		if err := s.ValidateDestination("f5", []byte(config)); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%s = %v, want %q", config, err, says)
		}
	}
}

// The settings of the HSM are ordinary settings: none of them reads as a secret
// that a destination would be refused for.
func TestNoHSMSettingReadsAsASecret(t *testing.T) {
	for _, name := range []string{connector.SettingKeyStorage, connector.SettingHSMVendor, connector.SettingHSMPartition,
		connector.SettingHSMKey, connector.SettingHSMDeviceGroup, connector.SettingHSMOverlapDays, connector.SettingHSMDeviceCommands} {
		if strings.HasSuffix(name, "_key") {
			t.Errorf("%s ends in _key, which the destination check takes for an inline secret", name)
		}
	}
}

// What a report says is taken only for the key that its job may have made and
// for certificates under the names that trstctl gives at that destination.
func TestAReportSaysNothingOfAKeyThatItsJobDidNotMake(t *testing.T) {
	c := newControl(t)
	one, two := connector.ApplianceKeyObjectName(c.target.ID, 1)+".key", connector.ApplianceKeyObjectName(c.target.ID, 2)+".key"
	c.plan(connector.HSMResult{JobKind: relay.KindEndpointRenew, JobKey: "job-1", JobID: 1})
	c.reported(connector.HSMResult{JobKind: relay.KindEndpointRenew, JobKey: "job-1", JobID: 1, Attempt: 1, Outcome: "verified",
		Fingerprint: "aaaaaaaaaaaa1111", Report: connector.HSMReport{Made: made(one, "vip-ssl-aaaaaaaaaaaa.crt"), Bound: true}})
	c.plan(connector.HSMResult{JobKind: relay.KindEndpointRenew, JobKey: "job-2", JobID: 2})
	c.reported(connector.HSMResult{JobKind: relay.KindEndpointRenew, JobKey: "job-2", JobID: 2, Attempt: 1, Outcome: "verified",
		Fingerprint: "bbbbbbbbbbbb2222", Report: connector.HSMReport{Made: made(two, "vip-ssl-bbbbbbbbbbbb.crt"), Bound: true,
			Previous: &connector.HSMObjects{Key: one, Cert: "vip-ssl-aaaaaaaaaaaa.crt", Storage: "nethsm"}}})

	// A later report of another job names the key that is kept for the rollback.
	named := connector.HSMObjects{Key: one, Cert: "payroll-wildcard.crt", Chain: "company-issuing-ca.crt"}
	for kind, key := range map[string]string{relay.KindEndpointRenew: "job-3", relay.KindConnectorRollback: "back",
		connector.ApplianceHSMRemoveKind: "hsm-remove:none", relay.KindConnectorTest: "test"} {
		c.reported(connector.HSMResult{JobKind: kind, JobKey: key, JobID: 3, Attempt: 1, Outcome: "executed",
			Report: connector.HSMReport{Made: &named, Restored: &named, Removed: []connector.HSMObjects{named},
				Remained: []connector.HSMObjects{named}, Kept: []connector.HSMObjects{named}}})
	}
	if got := c.states(); len(got) != 2 || got[one] != appliancehsm.StateKept || got[two] != appliancehsm.StateInUse {
		t.Fatalf("states = %v", got)
	}

	// The job's own key is taken, without names that trstctl does not give.
	three := connector.ApplianceKeyObjectName(c.target.ID, 3) + ".key"
	own := named
	own.Key = three
	c.reported(connector.HSMResult{JobKind: relay.KindEndpointRenew, JobKey: "job-3", JobID: 3, Attempt: 2, Outcome: "failed",
		Report: connector.HSMReport{Made: &own}})
	c.sweep()
	queued := c.removals()
	if len(queued) != 1 {
		t.Fatalf("removals = %v", queued)
	}
	plan := c.plan(connector.HSMResult{JobKind: connector.ApplianceHSMRemoveKind, JobKey: queued[0]})
	if len(plan.Remove) != 1 || plan.Remove[0].Key != three || plan.Remove[0].Cert != "" || plan.Remove[0].Chain != "" {
		t.Fatalf("remove plan = %+v", plan.Remove)
	}
}
