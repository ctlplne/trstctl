// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"strings"
	"testing"
)

// regulatedConfig returns a complete, coherent regulated-posture configuration
// built on the shipping defaults: the OPA policy gate on, four-eyes dual control
// with a >=2 threshold, a bound default certificate profile, and a revocation
// publication pointer. It is the baseline each negative test below mutates by
// removing exactly one regulated control so the resulting startup failure is
// attributable to that control (PKIGOV-003).
func regulatedConfig() *Config {
	c := Default()
	c.CA.GovernanceMode = GovernanceRegulated
	c.CA.Policy.Enabled = true
	c.CA.Policy.RequireApproval = true
	c.CA.Policy.RequiredApprovals = 2
	c.CA.DefaultProfile = "regulated-tls"
	c.CA.CRLDistributionPoints = []string{"http://crl.example.test/issuing.crl"}
	c.CA.OCSPServers = []string{"http://ocsp.example.test"}
	return c
}

// TestRegulatedGovernanceCompleteConfigBoots is the PKIGOV-003 positive
// acceptance: a fully-coherent regulated configuration validates (boots).
func TestRegulatedGovernanceCompleteConfigBoots(t *testing.T) {
	if err := regulatedConfig().Validate(); err != nil {
		t.Fatalf("a complete regulated config failed startup validation: %v", err)
	}
}

// TestStandardGovernanceImposesNoRegulatedCoupling confirms the default/standard
// posture does NOT require the regulated controls — a deployment that has not opted
// into regulated mode still boots with the controls independent (the shipping
// default), so PKIGOV-003 does not regress existing single-node deployments.
func TestStandardGovernanceImposesNoRegulatedCoupling(t *testing.T) {
	if err := Default().Validate(); err != nil {
		t.Fatalf("the default (standard) posture failed validation: %v", err)
	}
	c := Default()
	c.CA.GovernanceMode = GovernanceStandard
	// No policy, no approval, no profile, no revocation — all fine in standard mode.
	if err := c.Validate(); err != nil {
		t.Fatalf("explicit standard mode without the regulated controls failed validation: %v", err)
	}
}

func TestRegulatedGovernanceMissingPolicyFailsStartup(t *testing.T) {
	c := regulatedConfig()
	c.CA.Policy.Enabled = false
	assertRegulatedStartupError(t, c, "policy")
}

func TestRegulatedGovernanceMissingApprovalStoreFailsStartup(t *testing.T) {
	c := regulatedConfig()
	c.CA.Policy.RequireApproval = false
	assertRegulatedStartupError(t, c, "dual control")
}

// TestRegulatedGovernanceSingleApproverFailsStartup confirms an explicit
// single-approval threshold is not four-eyes and is rejected.
func TestRegulatedGovernanceSingleApproverFailsStartup(t *testing.T) {
	c := regulatedConfig()
	c.CA.Policy.RequiredApprovals = 1
	assertRegulatedStartupError(t, c, "distinct approvers")
}

func TestRegulatedGovernanceMissingDefaultProfileFailsStartup(t *testing.T) {
	c := regulatedConfig()
	c.CA.DefaultProfile = ""
	assertRegulatedStartupError(t, c, "default certificate profile")
}

func TestRegulatedGovernanceMissingRevocationFailsStartup(t *testing.T) {
	c := regulatedConfig()
	c.CA.CRLDistributionPoints = nil
	c.CA.OCSPServers = nil
	assertRegulatedStartupError(t, c, "revocation publication")
}

// TestRegulatedGovernanceFIPSRequiredButInactiveFailsStartup confirms that when a
// regulated config declares ca.require_fips but the FIPS module is not active, the
// config fails startup. fipsActive is overridden to model the non-FIPS build (the
// default test binary is non-FIPS, but pinning it makes the intent explicit and
// stable regardless of how the suite is built).
func TestRegulatedGovernanceFIPSRequiredButInactiveFailsStartup(t *testing.T) {
	prev := fipsActive
	fipsActive = func() bool { return false }
	defer func() { fipsActive = prev }()

	c := regulatedConfig()
	c.CA.RequireFIPS = true
	assertRegulatedStartupError(t, c, "FIPS 140-3 module")
}

// TestRegulatedGovernanceFIPSRequiredAndActiveBoots confirms the coherent case:
// regulated + require_fips with the module active validates.
func TestRegulatedGovernanceFIPSRequiredAndActiveBoots(t *testing.T) {
	prev := fipsActive
	fipsActive = func() bool { return true }
	defer func() { fipsActive = prev }()

	c := regulatedConfig()
	c.CA.RequireFIPS = true
	if err := c.Validate(); err != nil {
		t.Fatalf("regulated + require_fips with an active FIPS module failed startup: %v", err)
	}
}

// TestRegulatedGovernanceReportsEveryMissingControl confirms the failure is not
// fail-on-first: an empty regulated posture surfaces an actionable error for EVERY
// missing control at once, so an operator fixes the whole posture in one pass.
func TestRegulatedGovernanceReportsEveryMissingControl(t *testing.T) {
	c := Default()
	c.CA.GovernanceMode = GovernanceRegulated
	c.CA.Policy = PolicyGate{}
	c.CA.DefaultProfile = ""
	c.CA.CRLDistributionPoints = nil
	c.CA.OCSPServers = nil

	err := c.Validate()
	if err == nil {
		t.Fatal("an empty regulated posture booted; it must fail startup (PKIGOV-003)")
	}
	for _, want := range []string{"policy", "dual control", "default certificate profile", "revocation publication"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("regulated startup error is missing the %q control; got: %v", want, err)
		}
	}
}

// TestInvalidGovernanceModeRejected confirms an unknown governance mode is a
// startup error rather than silently treated as standard.
func TestInvalidGovernanceModeRejected(t *testing.T) {
	c := Default()
	c.CA.GovernanceMode = "audited-but-not-a-mode"
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "governance_mode") {
		t.Fatalf("an invalid governance_mode was not rejected with an actionable error; got: %v", err)
	}
}

func assertRegulatedStartupError(t *testing.T, c *Config, wantSubstr string) {
	t.Helper()
	err := c.Validate()
	if err == nil {
		t.Fatalf("regulated config missing %q booted; it must fail startup (PKIGOV-003)", wantSubstr)
	}
	if !strings.Contains(err.Error(), wantSubstr) {
		t.Fatalf("regulated startup error did not mention %q; got: %v", wantSubstr, err)
	}
}

// F264: the CA key-ceremony approval floor comes from deployment config, never
// from the request. Default 1; ca.ceremony_min_approvals raises it; regulated
// governance raises it to at least 2; a negative value is refused at startup.
func TestCeremonyApprovalFloorComesFromConfig(t *testing.T) {
	c := Default()
	if got := c.CA.CeremonyApprovalFloor(); got != 1 {
		t.Fatalf("default ceremony floor = %d, want 1", got)
	}
	env := map[string]string{"TRSTCTL_CA_CEREMONY_MIN_APPROVALS": "3"}
	loaded, err := Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("load with a ceremony floor: %v", err)
	}
	if got := loaded.CA.CeremonyApprovalFloor(); got != 3 {
		t.Fatalf("configured ceremony floor = %d, want 3", got)
	}
	regulated := regulatedConfig()
	if got := regulated.CA.CeremonyApprovalFloor(); got != 2 {
		t.Fatalf("regulated ceremony floor = %d, want 2", got)
	}
	regulated.CA.CeremonyMinApprovals = 4
	if got := regulated.CA.CeremonyApprovalFloor(); got != 4 {
		t.Fatalf("regulated floor with ca.ceremony_min_approvals=4 = %d, want 4", got)
	}
	negative := Default()
	negative.CA.CeremonyMinApprovals = -1
	if err := negative.Validate(); err == nil || !strings.Contains(err.Error(), "ca.ceremony_min_approvals must not be negative") {
		t.Fatalf("negative ceremony floor validation = %v, want a refusal naming ca.ceremony_min_approvals", err)
	}
}

// A216: scheduled CA rollover drafts are off by default and take only a CA
// calendar band from ca.rollover_draft_band_months.
func TestCARolloverDraftBandIsOptInAndMustBeACalendarBand(t *testing.T) {
	if got := Default().CA.RolloverDraftBandMonths; got != 0 {
		t.Fatalf("default rollover draft band = %d, want 0 (off)", got)
	}
	env := map[string]string{"TRSTCTL_CA_ROLLOVER_DRAFT_BAND_MONTHS": "12"}
	loaded, err := Load(func(k string) string { return env[k] })
	if err != nil || loaded.CA.RolloverDraftBandMonths != 12 {
		t.Fatalf("load rollover draft band = %+v, %v; want 12", loaded, err)
	}
	odd := Default()
	odd.CA.RolloverDraftBandMonths = 9
	if err := odd.Validate(); err == nil || !strings.Contains(err.Error(), "ca.rollover_draft_band_months") {
		t.Fatalf("a band the CA calendar does not use = %v, want a refusal naming ca.rollover_draft_band_months", err)
	}
}

// The regulated-mode startup errors tell the operator to set these variables,
// so each one must reach the field the error names, and setting all three must
// satisfy the controls the message lists.
func TestRegulatedGovernanceEnvironmentVariablesNamedByStartupErrorsBind(t *testing.T) {
	env := map[string]string{
		"TRSTCTL_CA_GOVERNANCE_MODE":               "regulated",
		"TRSTCTL_CA_POLICY_ENABLED":                "true",
		"TRSTCTL_CA_POLICY_REQUIRE_APPROVAL":       "true",
		"TRSTCTL_CA_DEFAULT_PROFILE":               "regulated-tls",
		"TRSTCTL_CA_REQUIRE_FIPS":                  "false",
		"TRSTCTL_CA_HIERARCHY_REVOCATION_BASE_URL": "",
	}
	cfg, err := Load(func(k string) string { return env[k] })
	if err != nil && !strings.Contains(err.Error(), "revocation publication") {
		t.Fatalf("load: %v", err)
	}
	if cfg == nil {
		cfg = Default()
		cfg.applyEnv(func(k string) string { return env[k] })
	}
	if !cfg.CA.Policy.Enabled || !cfg.CA.Policy.RequireApproval || cfg.CA.DefaultProfile != "regulated-tls" {
		t.Fatalf("env not bound: enabled=%v require_approval=%v default_profile=%q",
			cfg.CA.Policy.Enabled, cfg.CA.Policy.RequireApproval, cfg.CA.DefaultProfile)
	}
	// With the three variables set, the only regulated control still missing is
	// revocation publication; none of the three named controls is reported.
	err = cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "revocation publication") {
		t.Fatalf("expected only the revocation publication error, got %v", err)
	}
	for _, named := range []string{"ca.policy.enabled", "ca.policy.require_approval", "ca.default_profile"} {
		if strings.Contains(err.Error(), "set "+named) {
			t.Errorf("startup still asks for %s although its variable was set: %v", named, err)
		}
	}
	// Unset, they are not bound by accident.
	bare := Default()
	bare.applyEnv(func(string) string { return "" })
	if bare.CA.Policy.Enabled || bare.CA.Policy.RequireApproval || bare.CA.DefaultProfile != "" {
		t.Fatalf("unset variables changed the defaults: %+v", bare.CA)
	}
}

// The approval quorum is set from the environment like the switch that turns
// dual control on, so a two-person evaluation needs no JSON file.
func TestCAPolicyRequiredApprovalsBindsFromTheEnvironment(t *testing.T) {
	env := map[string]string{
		"TRSTCTL_CA_POLICY_ENABLED":            "true",
		"TRSTCTL_CA_POLICY_REQUIRE_APPROVAL":   "true",
		"TRSTCTL_CA_POLICY_REQUIRED_APPROVALS": "1",
	}
	cfg := Default()
	cfg.applyEnv(func(k string) string { return env[k] })
	if !cfg.CA.Policy.RequireApproval || cfg.CA.Policy.RequiredApprovals != 1 {
		t.Fatalf("required approvals = %d (require_approval %v), want 1", cfg.CA.Policy.RequiredApprovals, cfg.CA.Policy.RequireApproval)
	}
}

// Dual control defaults to the two-person way: one approver besides the
// requester. Regulated governance needs two, and a configured count wins.
func TestEffectiveRequiredApprovalsIsTwoPersonUnlessRegulated(t *testing.T) {
	standard := Default().CA
	if got := standard.EffectiveRequiredApprovals(); got != 1 {
		t.Fatalf("standard default = %d, want 1", got)
	}
	regulated := Default().CA
	regulated.GovernanceMode = GovernanceRegulated
	if got := regulated.EffectiveRequiredApprovals(); got != 2 {
		t.Fatalf("regulated default = %d, want 2", got)
	}
	configured := Default().CA
	configured.Policy.RequiredApprovals = 3
	if got := configured.EffectiveRequiredApprovals(); got != 3 {
		t.Fatalf("configured = %d, want 3", got)
	}
}
