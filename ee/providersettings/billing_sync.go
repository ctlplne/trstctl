// SPDX-License-Identifier: LicenseRef-trstctl-EE

// Package providersettings checks the Provider's settings of outside systems: the billing,
// ticket, device and documentation systems that provider.billing_sync names.
package providersettings

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"trstctl.com/trstctl/internal/config"
)

// BillingSyncMeters are the meters a period push carries.
var BillingSyncMeters = []string{"agents", "certificates_current", "secrets_stored"}

var (
	connectWiseCompanyPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	connectWiseClientPattern  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	// connectWiseConditionValue is what may sit inside a quoted conditions
	// value: the published grammar shows no escaping.
	connectWiseConditionValue = regexp.MustCompile(`^[A-Za-z0-9 _.,:;/()&@#+-]{1,100}$`)
)

// BillingTargetIDPattern is a target ID: lowercase, digits and dashes.
var BillingTargetIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// ProviderBillingTargetTypes are the target types this build can push to.
var ProviderBillingTargetTypes = map[string]struct{}{"json": {}, "connectwise": {}, "autotask": {}, "syncro": {}, "halopsa": {}, "gradient": {}, "pax8": {},
	"ninjaone": {}, "datto": {}, "ncentral": {}, "kaseya": {}, "automate": {}, "itglue": {}, "hudu": {}}

// Validate reports every problem with the configured outside systems of the Provider.
func Validate(b config.ProviderBillingSync) []error {
	var errs []error
	seen := map[string]bool{}
	for i, t := range b.Targets {
		where := fmt.Sprintf("provider.billing_sync.targets[%d]", i)
		if !BillingTargetIDPattern.MatchString(t.ID) {
			errs = append(errs, fmt.Errorf("%s.id must be 1-63 lowercase letters, digits or dashes", where))
		} else if seen[t.ID] {
			errs = append(errs, fmt.Errorf("%s.id %q is listed twice", where, t.ID))
		}
		seen[t.ID] = true
		if _, ok := ProviderBillingTargetTypes[t.Type]; !ok {
			errs = append(errs, fmt.Errorf("%s.type %q is not a target type this build connects to (json, connectwise, autotask, syncro, halopsa, gradient, pax8, ninjaone, datto, ncentral, kaseya, automate, itglue, hudu)", where, t.Type))
		}
		if len(t.Name) > 128 {
			errs = append(errs, fmt.Errorf("%s.name is longer than 128 characters", where))
		}
		u, err := url.Parse(strings.TrimSpace(t.Endpoint))
		switch {
		case err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http"):
			errs = append(errs, fmt.Errorf("%s.endpoint must be an absolute https URL", where))
		case u.Scheme == "http" && !t.AllowInsecureLoopback:
			errs = append(errs, fmt.Errorf("%s.endpoint must use https (http only with allow_insecure_loopback for a loopback test receiver)", where))
		case u.User != nil:
			errs = append(errs, fmt.Errorf("%s.endpoint must not carry credentials; use token_ref", where))
		}
		switch t.Type {
		case "json":
			errs = append(errs, validateJSONBillingTarget(where, t)...)
		case "connectwise":
			errs = append(errs, validateConnectWiseBillingTarget(where, t)...)
		case "autotask":
			errs = append(errs, validateAutotaskBillingTarget(where, t)...)
		case "syncro":
			errs = append(errs, validateSyncroBillingTarget(where, t)...)
		case "halopsa":
			errs = append(errs, validateHaloPSABillingTarget(where, t)...)
		case "gradient":
			errs = append(errs, validateGradientBillingTarget(where, t)...)
		case "pax8":
			errs = append(errs, validatePax8BillingTarget(where, t)...)
		case "ninjaone":
			errs = append(errs, validateNinjaOneTarget(where, t)...)
		case "datto":
			errs = append(errs, validateDattoTarget(where, t)...)
		case "ncentral":
			errs = append(errs, validateNCentralTarget(where, t)...)
		case "kaseya":
			errs = append(errs, validateKaseyaTarget(where, t)...)
		case "automate":
			errs = append(errs, validateAutomateTarget(where, t)...)
		case "itglue":
			errs = append(errs, validateITGlueTarget(where, t)...)
		case "hudu":
			errs = append(errs, validateHuduTarget(where, t)...)
		}
		if t.Type != "hudu" && t.Hudu != nil {
			errs = append(errs, fmt.Errorf("%s.hudu applies to hudu targets only", where))
		}
		if t.Type != "itglue" && t.ITGlue != nil {
			errs = append(errs, fmt.Errorf("%s.itglue applies to itglue targets only", where))
		}
		if t.Type != "automate" && t.Automate != nil {
			errs = append(errs, fmt.Errorf("%s.automate applies to automate targets only", where))
		}
		if t.Type != "kaseya" && t.Kaseya != nil {
			errs = append(errs, fmt.Errorf("%s.kaseya applies to kaseya targets only", where))
		}
		if t.Type != "ncentral" && t.NCentral != nil {
			errs = append(errs, fmt.Errorf("%s.ncentral applies to ncentral targets only", where))
		}
		if t.Type != "datto" && t.Datto != nil {
			errs = append(errs, fmt.Errorf("%s.datto applies to datto targets only", where))
		}
		if t.Type != "ninjaone" && t.NinjaOne != nil {
			errs = append(errs, fmt.Errorf("%s.ninjaone applies to ninjaone targets only", where))
		}
		if t.Type != "pax8" && t.Pax8 != nil {
			errs = append(errs, fmt.Errorf("%s.pax8 applies to pax8 targets only", where))
		}
		if t.Type != "gradient" && t.Gradient != nil {
			errs = append(errs, fmt.Errorf("%s.gradient applies to gradient targets only", where))
		}
		if t.Type != "halopsa" && t.HaloPSA != nil {
			errs = append(errs, fmt.Errorf("%s.halopsa applies to halopsa targets only", where))
		}
		if t.Type != "autotask" && t.Autotask != nil {
			errs = append(errs, fmt.Errorf("%s.autotask applies to autotask targets only", where))
		}
		if t.Type != "syncro" && t.Syncro != nil {
			errs = append(errs, fmt.Errorf("%s.syncro applies to syncro targets only", where))
		}
		switch t.EffectiveCadence() {
		case "monthly", "daily":
		default:
			errs = append(errs, fmt.Errorf("%s.cadence must be monthly or daily", where))
		}
		if t.AllowPrivateEndpoint && len(t.PrivateEgressCIDRs) == 0 {
			errs = append(errs, errors.New(where+".private_egress_cidrs must name the approved private destinations when allow_private_endpoint is set"))
		}
	}
	return errs
}

func validateJSONBillingTarget(where string, t config.ProviderBillingTarget) []error {
	var errs []error
	if strings.TrimSpace(t.SigningKeyRef) == "" {
		errs = append(errs, fmt.Errorf("%s.signing_key_ref is required: every push is HMAC-signed so the receiver can refuse a changed or replayed period", where))
	} else if err := validateDeploymentCredentialRef(t.SigningKeyRef); err != nil {
		errs = append(errs, fmt.Errorf("%s.signing_key_ref: %w", where, err))
	}
	if strings.TrimSpace(t.TokenRef) != "" {
		if err := validateDeploymentCredentialRef(t.TokenRef); err != nil {
			errs = append(errs, fmt.Errorf("%s.token_ref: %w", where, err))
		}
	}
	if t.ConnectWise != nil {
		errs = append(errs, fmt.Errorf("%s.connectwise applies to connectwise targets only", where))
	}
	return errs
}

var haloTenantPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// rmmFieldPattern is an RMM custom field name.
var rmmFieldPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)

func validateNinjaOneTarget(where string, t config.ProviderBillingTarget) []error {
	var errs []error
	if strings.TrimSpace(t.SigningKeyRef) != "" || strings.TrimSpace(t.TokenRef) != "" {
		errs = append(errs, fmt.Errorf("%s.signing_key_ref and token_ref apply to json targets only; a ninjaone target signs in with its client credentials", where))
	}
	if t.ConnectWise != nil {
		errs = append(errs, fmt.Errorf("%s.connectwise applies to connectwise targets only", where))
	}
	n := t.NinjaOne
	if n == nil {
		return append(errs, fmt.Errorf("%s.ninjaone is required for a ninjaone target", where))
	}
	where += ".ninjaone"
	if !validConnectWiseName(n.ClientID) {
		errs = append(errs, fmt.Errorf("%s.client_id must be the API client's ID (1-100 characters)", where))
	}
	if err := validateDeploymentCredentialRef(n.ClientSecretRef); err != nil {
		errs = append(errs, fmt.Errorf("%s.client_secret_ref: %w", where, err))
	}
	for _, script := range []struct {
		name string
		id   int64
	}{{"install_script_id", n.InstallScriptID}, {"upgrade_script_id", n.UpgradeScriptID}, {"remove_script_id", n.RemoveScriptID}} {
		if script.id <= 0 {
			errs = append(errs, fmt.Errorf("%s.%s must be an automation-library script ID", where, script.name))
		}
	}
	if n.RunAs != "" && !validConnectWiseName(n.RunAs) {
		errs = append(errs, fmt.Errorf("%s.run_as must be a credential role (1-100 characters)", where))
	}
	if n.HealthField != "" && !rmmFieldPattern.MatchString(n.HealthField) {
		errs = append(errs, fmt.Errorf("%s.health_field must be a custom field name (a letter, then letters, digits or underscores)", where))
	}
	return errs
}

// dattoTargetIDMax keeps rmm-<id>-<36-character device UID> within a
// 64-character certificate name.
const dattoTargetIDMax = 64 - len("rmm-") - len("-") - 36

func validateDattoTarget(where string, t config.ProviderBillingTarget) []error {
	var errs []error
	if strings.TrimSpace(t.SigningKeyRef) != "" || strings.TrimSpace(t.TokenRef) != "" {
		errs = append(errs, fmt.Errorf("%s.signing_key_ref and token_ref apply to json targets only; a datto target signs in with its API key and secret", where))
	}
	if t.ConnectWise != nil {
		errs = append(errs, fmt.Errorf("%s.connectwise applies to connectwise targets only", where))
	}
	if len(t.ID) > dattoTargetIDMax {
		errs = append(errs, fmt.Errorf("%s.id must be at most %d characters for a datto target: an installed agent enrolls as rmm-<id>-<device UID>, and a certificate name holds 64", where, dattoTargetIDMax))
	}
	d := t.Datto
	if d == nil {
		return append(errs, fmt.Errorf("%s.datto is required for a datto target", where))
	}
	where += ".datto"
	if err := validateDeploymentCredentialRef(d.APIKeyRef); err != nil {
		errs = append(errs, fmt.Errorf("%s.api_key_ref: %w", where, err))
	}
	if err := validateDeploymentCredentialRef(d.APISecretRef); err != nil {
		errs = append(errs, fmt.Errorf("%s.api_secret_ref: %w", where, err))
	}
	for _, component := range []struct{ name, uid string }{{"install_component_uid", d.InstallComponentUID},
		{"upgrade_component_uid", d.UpgradeComponentUID}, {"remove_component_uid", d.RemoveComponentUID}} {
		if !pax8IDPattern.MatchString(component.uid) {
			errs = append(errs, fmt.Errorf("%s.%s must be a component UID", where, component.name))
		}
	}
	if d.HealthUDF < 0 || d.HealthUDF > 30 {
		errs = append(errs, fmt.Errorf("%s.health_udf must be a user-defined field from 1 to 30 (0 for none)", where))
	}
	return errs
}

func validateNCentralTarget(where string, t config.ProviderBillingTarget) []error {
	var errs []error
	if strings.TrimSpace(t.SigningKeyRef) != "" || strings.TrimSpace(t.TokenRef) != "" {
		errs = append(errs, fmt.Errorf("%s.signing_key_ref and token_ref apply to json targets only; an ncentral target authenticates with its API user's JWT", where))
	}
	if t.ConnectWise != nil {
		errs = append(errs, fmt.Errorf("%s.connectwise applies to connectwise targets only", where))
	}
	n := t.NCentral
	if n == nil {
		return append(errs, fmt.Errorf("%s.ncentral is required for an ncentral target", where))
	}
	where += ".ncentral"
	if err := validateDeploymentCredentialRef(n.UserJWTRef); err != nil {
		errs = append(errs, fmt.Errorf("%s.user_jwt_ref: %w", where, err))
	}
	for _, script := range []struct {
		name string
		id   int64
	}{{"install_script_id", n.InstallScriptID}, {"upgrade_script_id", n.UpgradeScriptID}, {"remove_script_id", n.RemoveScriptID}} {
		if script.id <= 0 {
			errs = append(errs, fmt.Errorf("%s.%s must be a script repository item ID", where, script.name))
		}
	}
	if n.CredentialType != "" && !validConnectWiseName(n.CredentialType) {
		errs = append(errs, fmt.Errorf("%s.credential_type must be a task credential type (1-100 characters)", where))
	}
	if n.HealthPropertyID < 0 {
		errs = append(errs, fmt.Errorf("%s.health_property_id must be a device custom property ID (0 for none)", where))
	}
	return errs
}

func validateKaseyaTarget(where string, t config.ProviderBillingTarget) []error {
	var errs []error
	if strings.TrimSpace(t.SigningKeyRef) != "" || strings.TrimSpace(t.TokenRef) != "" {
		errs = append(errs, fmt.Errorf("%s.signing_key_ref and token_ref apply to json targets only; a kaseya target signs in with its user's personal access token", where))
	}
	if t.ConnectWise != nil {
		errs = append(errs, fmt.Errorf("%s.connectwise applies to connectwise targets only", where))
	}
	k := t.Kaseya
	if k == nil {
		return append(errs, fmt.Errorf("%s.kaseya is required for a kaseya target", where))
	}
	where += ".kaseya"
	if !validConnectWiseName(k.Username) || strings.Contains(k.Username, ":") {
		errs = append(errs, fmt.Errorf("%s.username must be the VSA user (1-100 characters, no colon)", where))
	}
	if err := validateDeploymentCredentialRef(k.AccessTokenRef); err != nil {
		errs = append(errs, fmt.Errorf("%s.access_token_ref: %w", where, err))
	}
	for _, proc := range []struct {
		name string
		id   int64
	}{{"install_procedure_id", k.InstallProcedureID}, {"upgrade_procedure_id", k.UpgradeProcedureID}, {"remove_procedure_id", k.RemoveProcedureID}} {
		if proc.id <= 0 {
			errs = append(errs, fmt.Errorf("%s.%s must be an agent procedure ID", where, proc.name))
		}
	}
	if !rmmFieldPattern.MatchString(k.EnrollmentField) {
		errs = append(errs, fmt.Errorf("%s.enrollment_field must name the custom field the install procedure reads (a letter, then letters, digits or underscores)", where))
	}
	if k.HealthField != "" && (!rmmFieldPattern.MatchString(k.HealthField) || k.HealthField == k.EnrollmentField) {
		errs = append(errs, fmt.Errorf("%s.health_field must be another custom field name", where))
	}
	return errs
}

func validateAutomateTarget(where string, t config.ProviderBillingTarget) []error {
	var errs []error
	if strings.TrimSpace(t.SigningKeyRef) != "" || strings.TrimSpace(t.TokenRef) != "" {
		errs = append(errs, fmt.Errorf("%s.signing_key_ref and token_ref apply to json targets only; an automate target signs in with its integrator user", where))
	}
	if t.ConnectWise != nil {
		errs = append(errs, fmt.Errorf("%s.connectwise applies to connectwise targets only", where))
	}
	a := t.Automate
	if a == nil {
		return append(errs, fmt.Errorf("%s.automate is required for an automate target", where))
	}
	where += ".automate"
	if !validConnectWiseName(a.Username) {
		errs = append(errs, fmt.Errorf("%s.username must be the integrator user (1-100 characters)", where))
	}
	if err := validateDeploymentCredentialRef(a.PasswordRef); err != nil {
		errs = append(errs, fmt.Errorf("%s.password_ref: %w", where, err))
	}
	if !pax8IDPattern.MatchString(a.ClientID) {
		errs = append(errs, fmt.Errorf("%s.client_id must be the integration's client ID (a GUID)", where))
	}
	if a.ExecuteCommandID <= 0 {
		errs = append(errs, fmt.Errorf("%s.execute_command_id must be the Automate command that executes a shell line", where))
	}
	for _, line := range []struct{ name, value string }{{"install_line", a.InstallLine}, {"upgrade_line", a.UpgradeLine}, {"remove_line", a.RemoveLine}} {
		v := strings.TrimSpace(line.value)
		if !strings.Contains(v, "!!! ") || len(v) > 1000 || strings.IndexFunc(v, unicode.IsControl) >= 0 {
			errs = append(errs, fmt.Errorf("%s.%s must be a shell line in Automate's \"<shell>!!! <arguments>\" form (at most 1000 characters)", where, line.name))
		}
	}
	return errs
}

// itglueNameKeyPattern is an IT Glue field name-key.
var itglueNameKeyPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,99}$`)

// validateConsoleURL checks a documentation target's console_url.
func validateConsoleURL(where, raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%s.console_url must be the trstctl console's https base URL", where)
	}
	return nil
}

func validateITGlueTarget(where string, t config.ProviderBillingTarget) []error {
	var errs []error
	if strings.TrimSpace(t.SigningKeyRef) != "" || strings.TrimSpace(t.TokenRef) != "" {
		errs = append(errs, fmt.Errorf("%s.signing_key_ref and token_ref apply to json targets only; an itglue target uses its API key", where))
	}
	if t.ConnectWise != nil {
		errs = append(errs, fmt.Errorf("%s.connectwise applies to connectwise targets only", where))
	}
	g := t.ITGlue
	if g == nil {
		return append(errs, fmt.Errorf("%s.itglue is required for an itglue target", where))
	}
	where += ".itglue"
	if err := validateDeploymentCredentialRef(g.APIKeyRef); err != nil {
		errs = append(errs, fmt.Errorf("%s.api_key_ref: %w", where, err))
	}
	if g.FlexibleAssetTypeID <= 0 {
		errs = append(errs, fmt.Errorf("%s.flexible_asset_type_id must be the records' flexible-asset type ID", where))
	}
	seen := map[string]bool{}
	for _, trait := range []struct {
		name, key string
		required  bool
	}{{"title", g.Traits.Title, true}, {"inventory", g.Traits.Inventory, true}, {"next_expiry", g.Traits.NextExpiry, false},
		{"count", g.Traits.Count, false}, {"link", g.Traits.Link, false}} {
		switch {
		case trait.key == "" && !trait.required:
		case !itglueNameKeyPattern.MatchString(trait.key):
			errs = append(errs, fmt.Errorf("%s.traits.%s must be a field name-key (lowercase letters, digits, dashes or underscores)", where, trait.name))
		case seen[trait.key]:
			errs = append(errs, fmt.Errorf("%s.traits.%s names a field another trait already uses", where, trait.name))
		}
		seen[trait.key] = trait.key != ""
	}
	if err := validateConsoleURL(where, g.ConsoleURL); err != nil {
		errs = append(errs, err)
	}
	return errs
}

// huduFieldPattern is a Hudu field label in lowercase with underscores.
var huduFieldPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_]{0,99}$`)

func validateHuduTarget(where string, t config.ProviderBillingTarget) []error {
	var errs []error
	if strings.TrimSpace(t.SigningKeyRef) != "" || strings.TrimSpace(t.TokenRef) != "" {
		errs = append(errs, fmt.Errorf("%s.signing_key_ref and token_ref apply to json targets only; a hudu target uses its API key", where))
	}
	if t.ConnectWise != nil {
		errs = append(errs, fmt.Errorf("%s.connectwise applies to connectwise targets only", where))
	}
	hu := t.Hudu
	if hu == nil {
		return append(errs, fmt.Errorf("%s.hudu is required for a hudu target", where))
	}
	where += ".hudu"
	if err := validateDeploymentCredentialRef(hu.APIKeyRef); err != nil {
		errs = append(errs, fmt.Errorf("%s.api_key_ref: %w", where, err))
	}
	if hu.AssetLayoutID <= 0 {
		errs = append(errs, fmt.Errorf("%s.asset_layout_id must be the records' asset layout ID", where))
	}
	seen := map[string]bool{}
	for _, field := range []struct {
		name, key string
		required  bool
	}{{"inventory", hu.Fields.Inventory, true}, {"next_expiry", hu.Fields.NextExpiry, false}, {"count", hu.Fields.Count, false},
		{"link", hu.Fields.Link, false}} {
		switch {
		case field.key == "" && !field.required:
		case !huduFieldPattern.MatchString(field.key):
			errs = append(errs, fmt.Errorf("%s.fields.%s must be a field label in lowercase with underscores", where, field.name))
		case seen[field.key]:
			errs = append(errs, fmt.Errorf("%s.fields.%s names a field another one already uses", where, field.name))
		}
		seen[field.key] = field.key != ""
	}
	if err := validateConsoleURL(where, hu.ConsoleURL); err != nil {
		errs = append(errs, err)
	}
	return errs
}

// pax8IDPattern is a Pax8 product or subscription ID.
var pax8IDPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func validatePax8BillingTarget(where string, t config.ProviderBillingTarget) []error {
	var errs []error
	if strings.TrimSpace(t.SigningKeyRef) != "" || strings.TrimSpace(t.TokenRef) != "" {
		errs = append(errs, fmt.Errorf("%s.signing_key_ref and token_ref apply to json targets only; a pax8 target signs in with its client credentials", where))
	}
	if t.ConnectWise != nil {
		errs = append(errs, fmt.Errorf("%s.connectwise applies to connectwise targets only", where))
	}
	p := t.Pax8
	if p == nil {
		return append(errs, fmt.Errorf("%s.pax8 is required for a pax8 target", where))
	}
	where += ".pax8"
	u, err := url.Parse(strings.TrimSpace(p.TokenURL))
	switch {
	case err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http"):
		errs = append(errs, fmt.Errorf("%s.token_url must be an absolute https URL", where))
	case u.Scheme == "http" && !t.AllowInsecureLoopback:
		errs = append(errs, fmt.Errorf("%s.token_url must use https (http only with allow_insecure_loopback for a loopback test receiver)", where))
	case u.User != nil:
		errs = append(errs, fmt.Errorf("%s.token_url must not carry credentials", where))
	}
	if p.Audience != "" && !validConnectWiseName(p.Audience) {
		errs = append(errs, fmt.Errorf("%s.audience must be 1-100 characters", where))
	}
	if !validConnectWiseName(p.ClientID) {
		errs = append(errs, fmt.Errorf("%s.client_id must be the vendor application's client ID (1-100 characters)", where))
	}
	if err := validateDeploymentCredentialRef(p.ClientSecretRef); err != nil {
		errs = append(errs, fmt.Errorf("%s.client_secret_ref: %w", where, err))
	}
	if len(p.Products) == 0 {
		errs = append(errs, fmt.Errorf("%s.products must map at least one meter (%s) to a Pax8 product", where, strings.Join(BillingSyncMeters, ", ")))
	}
	for _, meter := range slices.Sorted(maps.Keys(p.Products)) {
		prod := p.Products[meter]
		if !slices.Contains(BillingSyncMeters, meter) {
			errs = append(errs, fmt.Errorf("%s.products names %q, which is not a pushed meter (%s)", where, meter, strings.Join(BillingSyncMeters, ", ")))
		}
		if !pax8IDPattern.MatchString(prod.ProductID) || !validConnectWiseName(prod.UnitOfMeasurement) {
			errs = append(errs, fmt.Errorf("%s.products.%s needs a Pax8 product ID (a UUID) and a unit of measurement", where, meter))
		}
	}
	return errs
}

// gradientServicePattern is a Gradient service ID as it sits in a URL path.
var gradientServicePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func validateGradientBillingTarget(where string, t config.ProviderBillingTarget) []error {
	var errs []error
	if strings.TrimSpace(t.SigningKeyRef) != "" || strings.TrimSpace(t.TokenRef) != "" {
		errs = append(errs, fmt.Errorf("%s.signing_key_ref and token_ref apply to json targets only; a gradient target authenticates with gradient.token_ref", where))
	}
	if t.ConnectWise != nil {
		errs = append(errs, fmt.Errorf("%s.connectwise applies to connectwise targets only", where))
	}
	g := t.Gradient
	if g == nil {
		return append(errs, fmt.Errorf("%s.gradient is required for a gradient target", where))
	}
	where += ".gradient"
	if err := validateDeploymentCredentialRef(g.TokenRef); err != nil {
		errs = append(errs, fmt.Errorf("%s.token_ref: %w", where, err))
	}
	if len(g.Services) == 0 {
		errs = append(errs, fmt.Errorf("%s.services must map at least one meter (%s) to a Gradient service ID", where, strings.Join(BillingSyncMeters, ", ")))
	}
	for _, meter := range slices.Sorted(maps.Keys(g.Services)) {
		if !slices.Contains(BillingSyncMeters, meter) {
			errs = append(errs, fmt.Errorf("%s.services names %q, which is not a pushed meter (%s)", where, meter, strings.Join(BillingSyncMeters, ", ")))
		}
		if !gradientServicePattern.MatchString(g.Services[meter]) {
			errs = append(errs, fmt.Errorf("%s.services.%s must be a Gradient service ID (letters, digits, dashes or underscores)", where, meter))
		}
	}
	return errs
}

func validateHaloPSABillingTarget(where string, t config.ProviderBillingTarget) []error {
	var errs []error
	if strings.TrimSpace(t.SigningKeyRef) != "" || strings.TrimSpace(t.TokenRef) != "" {
		errs = append(errs, fmt.Errorf("%s.signing_key_ref and token_ref apply to json targets only; a halopsa target signs in with its client credentials", where))
	}
	if t.ConnectWise != nil {
		errs = append(errs, fmt.Errorf("%s.connectwise applies to connectwise targets only", where))
	}
	hp := t.HaloPSA
	if hp == nil {
		return append(errs, fmt.Errorf("%s.halopsa is required for a halopsa target", where))
	}
	where += ".halopsa"
	if hp.Tenant != "" && !haloTenantPattern.MatchString(hp.Tenant) {
		errs = append(errs, fmt.Errorf("%s.tenant must be the hosted tenant name (letters, digits, dots, dashes or underscores)", where))
	}
	if !validConnectWiseName(hp.ClientID) {
		errs = append(errs, fmt.Errorf("%s.client_id must be the API application's client ID (1-100 characters)", where))
	}
	if err := validateDeploymentCredentialRef(hp.ClientSecretRef); err != nil {
		errs = append(errs, fmt.Errorf("%s.client_secret_ref: %w", where, err))
	}
	if hp.RecurringInvoiceName != "" && !validConnectWiseName(hp.RecurringInvoiceName) {
		errs = append(errs, fmt.Errorf("%s.recurring_invoice_name must be 1-100 characters", where))
	}
	if len(hp.Items) == 0 {
		errs = append(errs, fmt.Errorf("%s.items must map at least one meter (%s) to a HaloPSA item ID", where, strings.Join(BillingSyncMeters, ", ")))
	}
	for _, meter := range slices.Sorted(maps.Keys(hp.Items)) {
		if !slices.Contains(BillingSyncMeters, meter) {
			errs = append(errs, fmt.Errorf("%s.items names %q, which is not a pushed meter (%s)", where, meter, strings.Join(BillingSyncMeters, ", ")))
		}
		if hp.Items[meter] <= 0 {
			errs = append(errs, fmt.Errorf("%s.items.%s must be a HaloPSA item ID", where, meter))
		}
	}
	if tk := hp.Tickets; tk != nil {
		if tk.TicketTypeID <= 0 {
			errs = append(errs, fmt.Errorf("%s.tickets.ticket_type_id must be a ticket type ID", where))
		}
		if tk.StatusClosedID <= 0 || tk.StatusNewID < 0 || tk.StatusNewID == tk.StatusClosedID {
			errs = append(errs, fmt.Errorf("%s.tickets.status_closed_id must be a status ID, different from status_new_id", where))
		}
		for _, kind := range tk.Kinds {
			if !slices.Contains(config.PSATicketAlertKinds, kind) {
				errs = append(errs, fmt.Errorf("%s.tickets.kinds names %q, which is not a ticketed alert kind (%s)", where, kind, strings.Join(config.PSATicketAlertKinds, ", ")))
			}
		}
	}
	return errs
}

func validateSyncroBillingTarget(where string, t config.ProviderBillingTarget) []error {
	var errs []error
	if strings.TrimSpace(t.SigningKeyRef) != "" || strings.TrimSpace(t.TokenRef) != "" {
		errs = append(errs, fmt.Errorf("%s.signing_key_ref and token_ref apply to json targets only; a syncro target authenticates with its api_token_ref", where))
	}
	if t.ConnectWise != nil {
		errs = append(errs, fmt.Errorf("%s.connectwise applies to connectwise targets only", where))
	}
	sy := t.Syncro
	if sy == nil {
		return append(errs, fmt.Errorf("%s.syncro is required for a syncro target", where))
	}
	where += ".syncro"
	if err := validateDeploymentCredentialRef(sy.APITokenRef); err != nil {
		errs = append(errs, fmt.Errorf("%s.api_token_ref: %w", where, err))
	}
	if sy.ScheduleName != "" && !validConnectWiseName(sy.ScheduleName) {
		errs = append(errs, fmt.Errorf("%s.schedule_name must be 1-100 characters", where))
	}
	if len(sy.Products) == 0 {
		errs = append(errs, fmt.Errorf("%s.products must map at least one meter (%s) to a Syncro product ID", where, strings.Join(BillingSyncMeters, ", ")))
	}
	for _, meter := range slices.Sorted(maps.Keys(sy.Products)) {
		if !slices.Contains(BillingSyncMeters, meter) {
			errs = append(errs, fmt.Errorf("%s.products names %q, which is not a pushed meter (%s)", where, meter, strings.Join(BillingSyncMeters, ", ")))
		}
		if sy.Products[meter] <= 0 {
			errs = append(errs, fmt.Errorf("%s.products.%s must be a Syncro product ID", where, meter))
		}
	}
	if tk := sy.Tickets; tk != nil {
		if !validConnectWiseName(tk.ProblemType) {
			errs = append(errs, fmt.Errorf("%s.tickets.problem_type must name a ticket problem type (1-100 characters)", where))
		}
		for _, status := range []struct{ name, value string }{{"status_new", tk.StatusNew}, {"status_closed", tk.StatusClosed}} {
			if status.value != "" && !validConnectWiseName(status.value) {
				errs = append(errs, fmt.Errorf("%s.tickets.%s must be a ticket status (1-100 characters)", where, status.name))
			}
		}
		if tk.EffectiveStatusNew() == tk.EffectiveStatusClosed() {
			errs = append(errs, fmt.Errorf("%s.tickets.status_new and status_closed must differ", where))
		}
		for _, kind := range tk.Kinds {
			if !slices.Contains(config.PSATicketAlertKinds, kind) {
				errs = append(errs, fmt.Errorf("%s.tickets.kinds names %q, which is not a ticketed alert kind (%s)", where, kind, strings.Join(config.PSATicketAlertKinds, ", ")))
			}
		}
	}
	return errs
}

func validateAutotaskBillingTarget(where string, t config.ProviderBillingTarget) []error {
	var errs []error
	if strings.TrimSpace(t.SigningKeyRef) != "" || strings.TrimSpace(t.TokenRef) != "" {
		errs = append(errs, fmt.Errorf("%s.signing_key_ref and token_ref apply to json targets only; an autotask target authenticates with its API user", where))
	}
	if t.ConnectWise != nil {
		errs = append(errs, fmt.Errorf("%s.connectwise applies to connectwise targets only", where))
	}
	at := t.Autotask
	if at == nil {
		return append(errs, fmt.Errorf("%s.autotask is required for an autotask target", where))
	}
	where += ".autotask"
	if !validConnectWiseName(at.Username) {
		errs = append(errs, fmt.Errorf("%s.username must be the API user (1-100 characters)", where))
	}
	for _, ref := range []struct{ name, value string }{{"secret_ref", at.SecretRef}, {"integration_code_ref", at.IntegrationCodeRef}} {
		if err := validateDeploymentCredentialRef(ref.value); err != nil {
			errs = append(errs, fmt.Errorf("%s.%s: %w", where, ref.name, err))
		}
	}
	if at.ContractName != "" && !validConnectWiseName(at.ContractName) {
		errs = append(errs, fmt.Errorf("%s.contract_name must be 1-100 characters", where))
	}
	if len(at.Services) == 0 {
		errs = append(errs, fmt.Errorf("%s.services must map at least one meter (%s) to an Autotask service ID", where, strings.Join(BillingSyncMeters, ", ")))
	}
	for _, meter := range slices.Sorted(maps.Keys(at.Services)) {
		if !slices.Contains(BillingSyncMeters, meter) {
			errs = append(errs, fmt.Errorf("%s.services names %q, which is not a pushed meter (%s)", where, meter, strings.Join(BillingSyncMeters, ", ")))
		}
		if at.Services[meter] <= 0 {
			errs = append(errs, fmt.Errorf("%s.services.%s must be an Autotask service ID", where, meter))
		}
	}
	if tk := at.Tickets; tk != nil {
		if tk.StatusNew <= 0 || tk.StatusComplete <= 0 || tk.StatusNew == tk.StatusComplete {
			errs = append(errs, fmt.Errorf("%s.tickets.status_new and status_complete must be two different ticket status picklist values", where))
		}
		if tk.Priority <= 0 {
			errs = append(errs, fmt.Errorf("%s.tickets.priority must be a ticket priority picklist value", where))
		}
		if tk.QueueID < 0 || tk.NoteType < 0 || tk.NotePublish < 0 {
			errs = append(errs, fmt.Errorf("%s.tickets.queue_id, note_type and note_publish cannot be negative", where))
		}
		for _, kind := range tk.Kinds {
			if !slices.Contains(config.PSATicketAlertKinds, kind) {
				errs = append(errs, fmt.Errorf("%s.tickets.kinds names %q, which is not a ticketed alert kind (%s)", where, kind, strings.Join(config.PSATicketAlertKinds, ", ")))
			}
		}
	}
	return errs
}

func validateConnectWiseBillingTarget(where string, t config.ProviderBillingTarget) []error {
	var errs []error
	if strings.TrimSpace(t.SigningKeyRef) != "" || strings.TrimSpace(t.TokenRef) != "" {
		errs = append(errs, fmt.Errorf("%s.signing_key_ref and token_ref apply to json targets only; a connectwise target authenticates with its API member's keys", where))
	}
	cw := t.ConnectWise
	if cw == nil {
		return append(errs, fmt.Errorf("%s.connectwise is required for a connectwise target", where))
	}
	where += ".connectwise"
	if !connectWiseCompanyPattern.MatchString(cw.CompanyID) {
		errs = append(errs, fmt.Errorf("%s.company_id must be the PSA login company (1-64 letters, digits, dots, dashes or underscores)", where))
	}
	if !connectWiseClientPattern.MatchString(cw.ClientID) {
		errs = append(errs, fmt.Errorf("%s.client_id must be the integration's clientId GUID", where))
	}
	for _, ref := range []struct{ name, value string }{{"public_key_ref", cw.PublicKeyRef}, {"private_key_ref", cw.PrivateKeyRef}} {
		if err := validateDeploymentCredentialRef(ref.value); err != nil {
			errs = append(errs, fmt.Errorf("%s.%s: %w", where, ref.name, err))
		}
	}
	if !connectWiseConditionValue.MatchString(cw.AgreementType) {
		errs = append(errs, fmt.Errorf("%s.agreement_type must be 1-100 letters, digits, spaces or common punctuation without quotes", where))
	}
	if len(cw.Products) == 0 {
		errs = append(errs, fmt.Errorf("%s.products must map at least one meter (%s) to a catalog product", where, strings.Join(BillingSyncMeters, ", ")))
	}
	if tk := cw.Tickets; tk != nil {
		if !validConnectWiseName(tk.Board) {
			errs = append(errs, fmt.Errorf("%s.tickets.board must name the service board (1-100 characters)", where))
		}
		if tk.NewStatus != "" && !validConnectWiseName(tk.NewStatus) {
			errs = append(errs, fmt.Errorf("%s.tickets.new_status must be a board status name (1-100 characters)", where))
		}
		if !validConnectWiseName(tk.ClosedStatus) {
			errs = append(errs, fmt.Errorf("%s.tickets.closed_status must name the board status that closes a ticket (1-100 characters)", where))
		}
		for _, kind := range tk.Kinds {
			if !slices.Contains(config.PSATicketAlertKinds, kind) {
				errs = append(errs, fmt.Errorf("%s.tickets.kinds names %q, which is not a ticketed alert kind (%s)", where, kind, strings.Join(config.PSATicketAlertKinds, ", ")))
			}
		}
	}
	for _, meter := range slices.Sorted(maps.Keys(cw.Products)) {
		product := cw.Products[meter]
		if !slices.Contains(BillingSyncMeters, meter) {
			errs = append(errs, fmt.Errorf("%s.products names %q, which is not a pushed meter (%s)", where, meter, strings.Join(BillingSyncMeters, ", ")))
		}
		if !connectWiseConditionValue.MatchString(product) {
			errs = append(errs, fmt.Errorf("%s.products.%s must be a catalog identifier of 1-100 letters, digits, spaces or common punctuation without quotes", where, meter))
		}
	}
	return errs
}

// validConnectWiseName is a board or status name: 1-100 characters, none of
// them control characters. Names travel only in JSON bodies, never inside a
// conditions query, so ConnectWise's sorting prefixes such as ">Closed" fit.
func validConnectWiseName(name string) bool {
	if strings.TrimSpace(name) == "" || utf8.RuneCountInString(name) > 100 {
		return false
	}
	return !strings.ContainsFunc(name, unicode.IsControl)
}

// validateDeploymentCredentialRef checks a deployment-level credential
// reference: a billing target belongs to the Provider, not to a tenant, so
// it reads a file or an environment variable, never a tenant's secret store.
func validateDeploymentCredentialRef(raw string) error {
	raw = strings.TrimSpace(raw)
	switch {
	case strings.HasPrefix(raw, "file:"):
		path := strings.TrimSpace(strings.TrimPrefix(raw, "file:"))
		if path == "" || !filepath.IsAbs(path) {
			return errors.New("file reference must contain an absolute path")
		}
		return nil
	case strings.HasPrefix(raw, "env:") && strings.TrimSpace(strings.TrimPrefix(raw, "env:")) != "":
		return nil
	default:
		return errors.New("must use file:/absolute/path or env:NAME")
	}
}
