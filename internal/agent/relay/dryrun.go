// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/connector"
)

// Dry-run: find out whether a deploy would work, without doing one (epic D5).
//
// The console's "test connection" button used to record a receipt saying the
// target's configuration parsed. That is true and nearly useless: it does not
// tell an operator whether the appliance is reachable, whether the credential
// still works, or whether the endpoint is the one they think it is. The status
// was renamed to say so honestly (config_validated) rather than claiming a test
// had passed. This is the test.
//
// Zero writes is a structural property here, not a promise. A dry-run NEVER
// calls connector.Run. After the base reachability probe, it asks the connector
// for a provider preview or reads its existing binding. Appliance authentication
// can open a session. No deployment, configuration write or commit is allowed.

// PlanStepStatus is the outcome of one dry-run step.
type PlanStepStatus string

const (
	// StepOK means the step resolved and a real deploy would proceed past it.
	StepOK PlanStepStatus = "ok"
	// StepFailed means a real deploy would stop here. The step's Detail says
	// why, in the specific terms an operator can act on — "connection refused",
	// not "test failed".
	StepFailed PlanStepStatus = "failed"
	// StepSkipped means the step does not apply to this connector.
	StepSkipped PlanStepStatus = "skipped"
)

// PlanStep is one thing a deploy would have to do, and whether it could.
type PlanStep struct {
	Name   string         `json:"name"`
	Status PlanStepStatus `json:"status"`
	Detail string         `json:"detail,omitempty"`
}

// Plan is what a real deploy would change, and whether it could run at all.
type Plan struct {
	Connector string     `json:"connector"`
	Target    string     `json:"target"`
	Endpoint  string     `json:"endpoint,omitempty"`
	Steps     []PlanStep `json:"steps"`
	// WouldMutate names, in operator language, what a real deploy would change
	// on the target. It is populated only when every step passed: describing a
	// mutation that could not happen would read as a plan rather than as a
	// failure.
	WouldMutate []string `json:"would_mutate,omitempty"`
	// Ready confirms that the checks in Steps passed. It cannot guarantee
	// permission to change configuration or a future deployment result.
	Ready bool `json:"ready"`
	// KeyStorage is where the device says the key in use lives, for a family
	// that tells.
	KeyStorage *connector.KeyReading `json:"key_storage,omitempty"`
}

// dryRunProbeTimeout bounds the reachability check. A dry-run is an interactive
// operation behind a console button — an operator waiting thirty seconds for a
// "cannot reach" answer will conclude the product is broken rather than the
// target.
const dryRunProbeTimeout = 10 * time.Second

// DryRun resolves everything a deploy would need and probes the target, without
// changing anything.
//
// It takes the same intent and redeemed material a real deploy takes, so a
// dry-run that passes is evidence about the deploy that would follow — not
// about a differently-configured dry-run path.
func DryRun(ctx context.Context, client *http.Client, intent DeployIntent, material Material) (Plan, error) {
	plan := Plan{Connector: intent.Connector, Target: intent.Target}

	if !executesIntent(intent.Connector, intent.TargetConfig) {
		plan.Steps = append(plan.Steps, PlanStep{
			Name: "connector", Status: StepFailed,
			Detail: fmt.Sprintf("connector %q is not executable by this relay", intent.Connector),
		})
		return plan, nil
	}
	plan.Steps = append(plan.Steps, PlanStep{
		Name: "connector", Status: StepOK,
		Detail: "this relay carries an executor for " + intent.Connector,
	})

	var target TargetConfig
	if len(intent.TargetConfig) > 0 {
		if err := json.Unmarshal(intent.TargetConfig, &target); err != nil {
			plan.Steps = append(plan.Steps, PlanStep{
				Name: "target-config", Status: StepFailed,
				Detail: "target configuration did not decode: " + err.Error(),
			})
			return plan, nil
		}
	}
	endpoint := strings.TrimSpace(target.Endpoint)
	if endpoint == "" {
		plan.Steps = append(plan.Steps, PlanStep{
			Name: "target-config", Status: StepFailed,
			Detail: "target configuration carries no endpoint",
		})
		return plan, nil
	}
	plan.Endpoint = endpoint
	plan.Steps = append(plan.Steps, PlanStep{
		Name: "target-config", Status: StepOK,
		Detail: "target configuration resolved for " + endpoint,
	})

	// Credential resolution, using the SAME require semantics the executor uses,
	// so a dry-run cannot pass on a credential set a deploy would reject.
	built, err := buildRelayConnector(intent.Connector, target, material)
	if err != nil {
		plan.Steps = append(plan.Steps, PlanStep{
			Name: "credentials", Status: StepFailed,
			// The error names which reference is missing, never a value.
			Detail: err.Error(),
		})
		return plan, nil
	}
	plan.Steps = append(plan.Steps, PlanStep{
		Name: "credentials", Status: StepOK,
		Detail: "every credential this connector needs was redeemed for this attempt",
	})

	defer closeBuilt(built, nil)
	// Keep authenticated probes on the exact transport and destination. A
	// redirect must never carry the appliance API key to another endpoint.
	if client != nil {
		probeClient := *client
		probeClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client = &probeClient
	}
	// Reachability. A read-only request: the endpoint either answers or it does
	// not, and either answer is information. A non-2xx response is NOT a failure
	// — appliance management APIs routinely return 401 or 404 on a bare GET to
	// their base URL, and treating that as unreachable would tell operators
	// their working F5 is down.
	step := probeEndpoint(ctx, client, endpoint)
	plan.Steps = append(plan.Steps, step)
	if step.Status == StepFailed {
		return plan, nil
	}

	// A response from the base URL proves only reachability. Require the
	// configured account to perform a specific read through the same sandbox.
	checkCtx, cancel := context.WithTimeout(ctx, dryRunProbeTimeout)
	defer cancel()
	detail, effects, key, err := checkTargetAccess(checkCtx, client, built, intent, target)
	if err != nil {
		plan.Steps = append(plan.Steps, PlanStep{Name: "target-access", Status: StepFailed, Detail: err.Error()})
		return plan, nil
	}
	plan.Steps = append(plan.Steps, PlanStep{Name: "target-access", Status: StepOK, Detail: detail})
	if intent.NeedsApplianceHSM || connector.KeysInHSM(intent.TargetConfig) {
		plan.KeyStorage = key
		previewHSM(checkCtx, client, intent, target, material, &plan)
		return plan, nil
	}
	if connector.KeyStorageFamily(intent.Connector) {
		step := checkKeyStorage(checkCtx, client, built, intent, target, key, &plan)
		plan.Steps = append(plan.Steps, step)
		if step.Status == StepFailed {
			return plan, nil
		}
	}
	plan.Ready = true
	plan.WouldMutate = effects
	return plan, nil
}

// checkKeyStorage reads where the key in use lives, so that a key in hardware is
// known before anything is planned for it.
func checkKeyStorage(ctx context.Context, client *http.Client, built connector.Connector, intent DeployIntent, target TargetConfig, key *connector.KeyReading, plan *Plan) PlanStep {
	step := PlanStep{Name: "key-storage", Status: StepOK}
	// A provider preview does not read the key, so it is read now.
	if key == nil {
		current, err := connector.RunReadback(ctx, built, connector.NewHTTPOps(client), readbackName(intent, target))
		if err != nil || current.Key == nil {
			step.Status, step.Detail = StepFailed, "where the key in use lives could not be read"
			return step
		}
		key = current.Key
	}
	plan.KeyStorage = key
	switch {
	case connector.CheckKeyStorage(*key, intent.SoftwareKeyAllowed) != nil:
		step.Status, step.Detail = StepFailed, key.Words()
	case key.Storage == connector.KeyUnknown:
		step.Detail = "the device does not tell where the key in use lives; an administrator allowed a software key for this destination"
	case key.Storage == connector.KeyNone:
		step.Detail = "no key is bound, so none would be replaced"
	default:
		step.Detail = "the key in use is a software key"
	}
	return step
}

// readbackName is what a readback of this destination asks the device about.
func readbackName(intent DeployIntent, target TargetConfig) string {
	if intent.Connector == "f5" && strings.TrimSpace(target.ClientSSLProfile) != "" {
		return strings.TrimSpace(target.ClientSSLProfile)
	}
	return intent.Target
}

// checkTargetAccess returns only closed diagnostics. Never put a remote
// response, URL error or credential in the signed test receipt.
func checkTargetAccess(ctx context.Context, client *http.Client, built connector.Connector, intent DeployIntent, target TargetConfig) (string, []string, *connector.KeyReading, error) {
	if client == nil || requireApplianceHTTPS(target) != nil {
		return "", nil, nil, errors.New("authenticated access needs a trusted HTTPS endpoint")
	}
	ops := connector.NewHTTPOps(client)
	if _, ok := built.(connector.Previewer); ok {
		preview, err := connector.RunPreview(ctx, built, ops, intent.Target)
		if err != nil && intent.Connector == "netscaler" {
			if errors.Is(err, connector.ErrSaveBlocked) {
				return "", nil, nil, errors.New("check for pending changes and nsconfig read permission before saving")
			}
			return "", nil, nil, errors.New("check NetScaler credentials, certkey and virtual server binding")
		}
		if err != nil {
			return "", nil, nil, errors.New("the provider read failed. Check the endpoint, credential lifetime and read permission")
		}
		return preview.Detail, preview.WouldMutate, nil, nil
	}
	name := intent.Target
	if intent.Connector == "f5" {
		name = strings.TrimSpace(target.ClientSSLProfile)
		if name == "" {
			return "", nil, nil, errors.New("name the Client SSL profile to check")
		}
	}
	current, err := connector.RunReadback(ctx, built, ops, name)
	if errors.Is(err, connector.ErrReadbackNotConfigured) || errors.Is(err, connector.ErrReadbackUnsupported) {
		return "", nil, nil, errors.New("this target has no configured read-only check. Configure the binding before relying on a connection test")
	}
	if err != nil {
		if intent.Connector == "f5" {
			return "", nil, nil, errors.New("the management read failed. Check credentials, read permission and the Client SSL profile. Set cert_key_chain_name to one existing server slot on a shared profile")
		}
		return "", nil, nil, errors.New("the management read failed. Check the credentials, read permission and target binding")
	}
	if current.ObjectName == "" {
		return "", nil, nil, errors.New("the configured target was not found. Check the object name and read permission")
	}
	if !current.Bound {
		switch intent.Connector {
		case "cisco":
			return "", nil, nil, errors.New("check that one certificate holds all requested roles on the ISE node before replacing it")
		case "fortigate":
			return "", nil, nil, errors.New("check the existing FortiGate certificate for the selected administrator or SSL-VPN setting before replacing it")
		}
		return "", nil, nil, errors.New("verify the existing service binding on every device before replacing the certificate")
	}
	return "The management account read the configured target. Write access and live traffic still need verification.", wouldMutate(intent.Connector, target), current.Key, nil
}

func configurationSavePlan(target TargetConfig) string {
	if target.ConfigurationSave == "exclusive_device" {
		return "request a device-wide configuration save after binding verification. Exclude other administrators for the whole change"
	}
	return "review pending changes and save the configuration manually before reboot"
}

// probeEndpoint checks transport reachability. GET, no body, no
// state: the request cannot change anything on the target even if the target
// wanted it to.
func probeEndpoint(ctx context.Context, client *http.Client, endpoint string) PlanStep {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return PlanStep{
			Name: "reachability", Status: StepFailed,
			Detail: fmt.Sprintf("endpoint %q is not a usable URL", endpoint),
		}
	}
	probeCtx, cancel := context.WithTimeout(ctx, dryRunProbeTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return PlanStep{Name: "reachability", Status: StepFailed, Detail: "could not build a probe request"}
	}
	if client == nil {
		// No silent fallback to the ambient client: the caller configures the
		// relay's transport deliberately (timeouts, redirect policy, trust), and
		// quietly substituting a different one would make the probe test
		// something other than what a deploy would use.
		return PlanStep{
			Name: "reachability", Status: StepFailed,
			Detail: "no HTTP client was configured for this relay",
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		// The transport error is the useful part — "connection refused",
		// "certificate signed by unknown authority", "no such host" each send an
		// operator somewhere different. It names the endpoint, which the
		// operator supplied, and carries no credential: the probe sends none.
		return PlanStep{
			Name: "reachability", Status: StepFailed,
			Detail: "could not reach the target: " + summarizeTransportError(err),
		}
	}
	defer func() { _ = resp.Body.Close() }()
	return PlanStep{
		Name: "reachability", Status: StepOK,
		Detail: fmt.Sprintf("target answered on %s (HTTP %d); a non-2xx here is normal for a management API probed without a request path",
			parsed.Host, resp.StatusCode),
	}
}

// summarizeTransportError keeps the diagnostic and drops the rest. A Go
// transport error embeds the full URL including any query string; the endpoint
// is operator-supplied and carries no secret, but the habit of trimming what is
// forwarded is the right one on a path that runs beside credential handling.
func summarizeTransportError(err error) string {
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		return urlErr.Err.Error()
	}
	return err.Error()
}

// wouldMutate describes, in operator language, what a real deploy would change.
//
// It is per connector family rather than generic, because "it would deploy a
// certificate" tells an operator nothing they did not already know. What they
// want to know before authorizing is which named object on their appliance is
// about to be replaced.
func wouldMutate(connectorName string, target TargetConfig) []string {
	object := strings.TrimSpace(target.ObjectName)
	if object == "" {
		object = "an object named after the deployment target"
	}
	switch connectorName {
	case "f5":
		profile := strings.TrimSpace(target.ClientSSLProfile)
		if profile == "" {
			profile = "the configured client-SSL profile"
		}
		if target.CertKeyChainName != "" {
			profile += " slot " + target.CertKeyChainName
		}
		steps := []string{
			"upload the certificate and key to /mgmt/shared/file-transfer as " + object,
			"create or replace the sys crypto cert and key objects for " + object,
			"point client-SSL profile " + profile + " at the new certificate", configurationSavePlan(target),
		}
		if peer := strings.TrimSpace(target.PeerEndpoint); peer != "" {
			// HA pair (E1): the same three changes happen on the standby too,
			// because its certificate store does not replicate from the active
			// node. Naming the peer here is what tells an operator this is a
			// two-appliance change before they authorize it.
			steps = append(steps, "repeat all of the above on the HA peer "+peer+" (its certificate store does not sync)")
		}
		return steps
	case "netscaler":
		location := strings.TrimSpace(target.FileLocation)
		if location == "" {
			location = "the appliance's default certificate directory"
		}
		return []string{
			"upload the certificate and key into " + location,
			"update the sslcertkey binding for " + object, configurationSavePlan(target),
		}
	case "a10":
		return []string{
			"upload the certificate and key to the device's certificate store",
			"rebind " + object + " to the new certificate", configurationSavePlan(target),
		}
	case "cisco":
		if node := strings.TrimSpace(target.NodeHostname); node != "" {
			return []string{
				"import the certificate and key as an ISE system certificate on " + node,
				"move the " + strings.Join(target.CertificateRoles, ", ") + " roles to it; the previous certificate stays for rollback",
			}
		}
		return []string{"import the certificate and key under " + object}
	case "kemp":
		return []string{"replace the certificate on virtual service " + object}
	case "fortigate":
		switch strings.TrimSpace(target.BindTo) {
		case "admin":
			return []string{"import a fingerprint-named certificate and key", "set admin-server-cert on the FortiGate administration interface"}
		case "ssl-vpn":
			return []string{"import a fingerprint-named certificate and key", "set servercert on the FortiGate SSL-VPN portal"}
		}
		return []string{"import the certificate and key as " + object + " without changing a service binding"}
	case "paloalto":
		if rule := strings.TrimSpace(target.InspectionRule); rule != "" && target.Manager == "panorama" {
			return []string{
				"check the rule " + rule + " of device group " + target.DeviceGroup + " on Panorama and each firewall of the group, and change nothing",
				"import the new certificate and key into the template and add the certificate to the rule beside the old one",
				"commit only the changes of " + target.CommitAdmin + " on Panorama and push them to exactly those firewalls",
				"ask each firewall whether its active configuration holds the certificate",
				"after the server has the new certificate, look for it in the firewalls' decryption logs",
				"after the overlap, take the old certificate out of the rule, commit and push again",
			}
		} else if rule != "" && target.PeerEndpoint != "" {
			return []string{
				"check the rule " + rule + " on both members of the pair and their synchronization, and change nothing",
				"import the new certificate and key and add the certificate to the rule beside the old one, on the active member",
				"commit only the changes of " + target.CommitAdmin + " and ask each member whether its active configuration holds the certificate",
				"after the server has the new certificate, look for it in the decryption logs",
				"after the overlap, take the old certificate out of the rule and commit again",
			}
		} else if rule != "" {
			return []string{
				"check the rule " + rule + ", its log settings, locks and uncommitted changes, and change nothing",
				"import the new certificate and key and add the certificate to the rule " + rule + " beside the old one",
				"commit only the changes of " + target.CommitAdmin + " and read the active configuration",
				"after the server has the new certificate, look for it in the decryption log",
				"after the overlap, take the old certificate out of the rule and commit again",
			}
		}
		if target.SSLTLSProfile == "" {
			return []string{"import the certificate as " + object + " and leave it staged for an operator commit"}
		}
		return []string{"import a fingerprint-named certificate and update shared profile " + target.SSLTLSProfile,
			"request a partial commit of changes by " + target.CommitAdmin + ", wait for the job and check the active profile"}
	default:
		return []string{"replace the certificate bound to " + object}
	}
}
