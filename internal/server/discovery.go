// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/drift"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/cloudentitlements/assessment"
	"trstctl.com/trstctl/internal/cloudentitlements/azureiam"
	"trstctl.com/trstctl/internal/cloudentitlements/gcpiam"
	"trstctl.com/trstctl/internal/credref"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/discovery"
	"trstctl.com/trstctl/internal/discovery/apikey"
	"trstctl.com/trstctl/internal/discovery/cloudcert"
	"trstctl.com/trstctl/internal/discovery/cloudcert/acmdisc"
	"trstctl.com/trstctl/internal/discovery/cloudcert/gcmdisc"
	"trstctl.com/trstctl/internal/discovery/cloudcert/kvdisc"
	"trstctl.com/trstctl/internal/discovery/cloudkeys"
	"trstctl.com/trstctl/internal/discovery/cloudkms"
	"trstctl.com/trstctl/internal/discovery/cloudsecret"
	awssmdisc "trstctl.com/trstctl/internal/discovery/cloudsecret/awssm"
	azurekvsecretdisc "trstctl.com/trstctl/internal/discovery/cloudsecret/azurekv"
	gcpsmdisc "trstctl.com/trstctl/internal/discovery/cloudsecret/gcpsm"
	vaultkvdisc "trstctl.com/trstctl/internal/discovery/cloudsecret/vaultkv"
	"trstctl.com/trstctl/internal/discovery/compromise"
	"trstctl.com/trstctl/internal/discovery/ctmonitor"
	"trstctl.com/trstctl/internal/discovery/driftplan"
	"trstctl.com/trstctl/internal/discovery/k8stls"
	"trstctl.com/trstctl/internal/discovery/lbtls"
	"trstctl.com/trstctl/internal/discovery/netscan"
	"trstctl.com/trstctl/internal/discovery/nhi"
	"trstctl.com/trstctl/internal/discovery/nhibehavior"
	"trstctl.com/trstctl/internal/discovery/oauthgrant"
	"trstctl.com/trstctl/internal/discovery/serviceaccount"
	"trstctl.com/trstctl/internal/discovery/sourcecatalog"
	"trstctl.com/trstctl/internal/egress"
	"trstctl.com/trstctl/internal/keyposture"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/outboundcred"
	"trstctl.com/trstctl/internal/pamsignin"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/scancollect"
	"trstctl.com/trstctl/internal/secretscan"
	"trstctl.com/trstctl/internal/secretscan/validity"
	"trstctl.com/trstctl/internal/store"
)

type manualDiscoveryConfig struct {
	Findings []manualDiscoveryFinding `json:"findings"`
}

type cloudCertificateDiscoveryConfig struct {
	Providers []cloudCertificateProviderConfig `json:"providers"`
}

type cloudCertificateProviderConfig struct {
	Provider             string   `json:"provider"`
	Region               string   `json:"region"`
	Endpoint             string   `json:"endpoint"`
	AllowPrivateEndpoint bool     `json:"allow_private_endpoint"`
	PrivateEgressCIDRs   []string `json:"private_egress_cidrs"`
	AccessKeyIDRef       string   `json:"access_key_id_ref"`
	SecretAccessKeyRef   string   `json:"secret_access_key_ref"`
	SessionTokenRef      string   `json:"session_token_ref"`
	VaultURL             string   `json:"vault_url"`
	TokenRef             string   `json:"token_ref"`
	// WriteTokenRef (azure-keyvault only, N2) is a separate credential allowed to
	// disable a certificate version in the vault; discovery itself never writes,
	// and a vault without one cannot be disabled through trstctl.
	WriteTokenRef string `json:"write_token_ref"`
	Project       string `json:"project"`
	Location      string `json:"location"`
	// ActivityEndpoint (gcp-iam cloud access keys, M3-L1) is where a key's
	// last authentication is read: Policy Analyzer by default.
	ActivityEndpoint string `json:"activity_endpoint"`
	// SubscriptionID (azure-network, A167-L1) names the Azure subscription
	// whose public IPs, network security groups and route tables are read.
	SubscriptionID string `json:"subscription_id"`
	// ELBEndpoint (aws-ec2 cloud_network_path, A167-L2) is where load
	// balancers' listeners and security groups are read: the Region's
	// Elastic Load Balancing endpoint by default.
	ELBEndpoint string `json:"elb_endpoint"`
}

type cloudSecretProviderConfig = cloudsecret.ProviderConfig

type ctLogDiscoveryConfig struct {
	Logs                 []string `json:"logs"`
	Log                  string   `json:"log"`
	WatchedDomains       []string `json:"watched_domains"`
	Domain               string   `json:"domain"`
	MaxBatch             int      `json:"max_batch"`
	AllowPrivateEndpoint bool     `json:"allow_private_endpoint"`
	PrivateEgressCIDRs   []string `json:"private_egress_cidrs"`
	// CABundlePEM is the CA of a log of one's own, trusted beside the system roots.
	CABundlePEM string `json:"ca_bundle_pem"`
}

type manualDiscoveryFinding struct {
	Kind        string          `json:"kind"`
	Ref         string          `json:"ref"`
	Provenance  string          `json:"provenance"`
	Fingerprint string          `json:"fingerprint"`
	RiskScore   int             `json:"risk_score"`
	Metadata    json.RawMessage `json:"metadata"`
}

func (d *issuanceDispatcher) handleDiscoveryRun(ctx context.Context, m orchestrator.Message) error {
	if d.orch == nil || d.store == nil || d.idem == nil {
		return errors.New("server: discovery dispatcher is not configured")
	}
	var p projections.DiscoveryRunQueued
	if err := json.Unmarshal(m.Payload, &p); err != nil {
		return fmt.Errorf("server: decode discovery.run payload: %w", err)
	}
	if p.ID == "" || p.SourceID == "" {
		return nil
	}
	_, err := d.idem.Do(ctx, m.TenantID, "discovery:"+m.IdempotencyKey, func(ctx context.Context) ([]byte, error) {
		run, err := d.store.GetDiscoveryRun(ctx, m.TenantID, p.ID)
		if err != nil {
			return nil, err
		}
		if discoveryRunTerminal(run.Status) {
			return []byte(run.Status), nil
		}
		if run.Status == "queued" {
			if err := d.orch.StartDiscoveryRun(ctx, m.TenantID, p.ID); err != nil {
				return nil, err
			}
		}
		src, err := d.store.GetDiscoverySource(ctx, m.TenantID, p.SourceID)
		if err != nil {
			return nil, err
		}
		ctx = withDiscoveryCredentialFailures(ctx, m.TenantID, src.ID, src.Kind)
		rep, status, msg, err := d.executeDiscoveryRun(ctx, m.TenantID, src, p)
		if err != nil {
			return nil, err
		}
		authority := d.discoveryDiagnosticAuthority(ctx, m.TenantID, src, rep.NotDelivered, rep.TargetResults)
		authority.KubernetesNamespace = rep.NotDeliveredNamespace
		authority.ArtifactCleanup = rep.ArtifactCleanup
		authority.ProviderFailures = rep.ProviderFailures
		authority.WeakKeysOmitted = rep.WeakKeysOmitted
		if src.Kind == k8stls.SourceKind && rep.Discovered > len(rep.TargetResults) {
			authority.KubernetesOutcomesListed = len(rep.TargetResults)
		}
		if err := d.orch.CompleteDiscoveryRunWithDiagnostics(ctx, m.TenantID, store.DiscoveryRun{
			ID: p.ID, Status: status, Targets: rep.Targets, Discovered: rep.Discovered,
			Failed: rep.Failed, Rejected: rep.Rejected, Error: msg,
			TargetResults: discoveryTargetResults(rep.TargetResults),
		}, authority); err != nil {
			return nil, err
		}
		return []byte(status), nil
	})
	return err
}

func (d *issuanceDispatcher) discoveryDiagnosticAuthority(ctx context.Context, tenantID string, src store.DiscoverySource, notDelivered int, targets []netscan.TargetResult) orchestrator.DiscoveryDiagnosticAuthority {
	var authority orchestrator.DiscoveryDiagnosticAuthority
	if observed, _ := ctx.Value(discoveryCredentialFailuresKey{}).(*discoveryCredentialFailures); observed != nil &&
		observed.tenantID == tenantID && observed.sourceID == src.ID && observed.kind == src.Kind {
		authority.AllowsEnvironmentName = observed.permitsName
		authority.AllowsRefusedOrigin = observed.permitsOrigin
	}
	for _, target := range targets {
		if target.RefusedOrigin != "" && authority.AllowsRefusedOrigin != nil && authority.AllowsRefusedOrigin(target.RefusedOrigin) {
			if authority.RefusedOrigins == nil {
				authority.RefusedOrigins = make(map[string]string)
			}
			authority.RefusedOrigins[target.Target] = target.RefusedOrigin
		}
	}
	for _, target := range targets {
		if target.Said != "" {
			if authority.ProviderReasons == nil {
				authority.ProviderReasons = make(map[string]string)
			}
			authority.ProviderReasons[target.Target] = target.Said
		}
	}
	if src.Kind != k8stls.SourceKind {
		return authority
	}
	settings, err := k8stls.DeliverySettings(src.Config)
	if err != nil {
		return authority
	}
	authority.KubernetesOwnerID = settings.OwnerID
	authority.KubernetesNotDelivered = notDelivered
	authority.KubernetesNamespaces = make(map[string]string)
	for _, target := range targets {
		if target.Kind != k8stls.FindingKind {
			continue
		}
		_, address, _ := strings.Cut(target.Target, ":")
		if namespace, _, ok := strings.Cut(address, "/"); ok {
			authority.KubernetesNamespaces[target.Target] = namespace
		}
	}
	return authority
}

func discoveryProviderFailure(ordinal int, err error) netscan.ProviderFailure {
	var missing *missingEnvironmentCredential
	return netscan.ProviderFailure{Ordinal: ordinal, Err: err, MissingBoundCredential: errors.As(err, &missing)}
}

// discoveryRunRelayOwned closes the old production escape hatch too: rows
// queued before AUD-28 lack the execution field, so source kind is checked as a
// compatibility fallback before the dispatcher performs any receiver I/O.
func (d *issuanceDispatcher) discoveryRunRelayOwned(ctx context.Context, m orchestrator.Message) (bool, error) {
	var p projections.DiscoveryRunQueued
	if err := json.Unmarshal(m.Payload, &p); err != nil {
		return false, fmt.Errorf("server: decode discovery.run payload: %w", err)
	}
	if p.Execution == "relay" {
		return true, nil
	}
	if p.SourceID == "" || d.store == nil {
		return false, nil
	}
	source, err := d.store.GetDiscoverySource(ctx, m.TenantID, p.SourceID)
	if err != nil {
		return false, err
	}
	return source.Kind == "network" || source.Kind == "ssh", nil
}

// discoveryRunExecutor executes one discovery run for a source of a specific
// kind on behalf of the dispatcher.
type discoveryRunExecutor func(d *issuanceDispatcher, ctx context.Context, tenantID string, src store.DiscoverySource, run projections.DiscoveryRunQueued) (netscan.Report, string, string, error)

// discoveryRunExecutors is THE catalog of served discovery-source kinds: the
// set the server can actually execute when a run is queued. Coverage treats
// this registry as authoritative (see internal/cbom/coverage) —
// TestEveryDiscoverySourceDeclaresEnvelope requires every kind here to carry
// an observability envelope, and every envelope (bar the manual fallback) to
// name a kind here, so the two cannot drift. A kind absent from this map
// falls back to recording operator-supplied manual findings.
var discoveryRunExecutors = map[string]discoveryRunExecutor{
	"network":           (*issuanceDispatcher).executeRelayOwnedDiscoveryRun,
	"ssh":               (*issuanceDispatcher).executeRelayOwnedDiscoveryRun,
	"cloud_certificate": (*issuanceDispatcher).executeCloudCertificateDiscoveryRun,
	// cloud_network_path validates the endpoints the exposure posture names
	// (A167); its own run only checks the source can be read.
	orchestrator.AttackPathSourceKind: (*issuanceDispatcher).executeCloudNetworkPathDiscoveryRun,
	// M3: a cloud account's IAM user access keys with their age and last use.
	cloudkeys.SourceKind:  (*issuanceDispatcher).executeCloudAccessKeyDiscoveryRun,
	assessment.SourceKind: (*issuanceDispatcher).executeCloudMachineEntitlementRun,
	azureiam.SourceKind:   (*issuanceDispatcher).executeAzureMachineIdentityRun,
	gcpiam.SourceKind:     (*issuanceDispatcher).executeGCPMachineIdentityRun,
	// X4: an account and Region's KMS keys with type, size and rotation status.
	cloudkms.SourceKind: (*issuanceDispatcher).executeCloudKMSKeyDiscoveryRun,
	// X4: the TLS policy each AWS load-balancer listener or BIG-IP virtual
	// server enforces, and one crypto-inventory finding at its oldest version.
	lbtls.SourceKind: (*issuanceDispatcher).executeLoadBalancerTLSDiscoveryRun,
	// AUD-O1: the product's weak-key audit, run now when an operator asks.
	orchestrator.WeakKeyAuditSourceKind: (*issuanceDispatcher).executeWeakKeyAuditRun,
	// secret_store routes through the same served secret-manager
	// connectors as cloud_secret (aws-secrets-manager, gcp-secret-manager,
	// azure-key-vault, hashicorp-vault): the kinds share the providers
	// config shape, so the previously executor-less kind now runs for the
	// served backends, and a provider outside that set fails with the
	// connector's clear "unsupported provider" error instead of the
	// generic no-connector fallback (A0.2b).
	cloudsecret.SourceKind:    (*issuanceDispatcher).executeCloudSecretDiscoveryRun,
	"secret_store":            (*issuanceDispatcher).executeCloudSecretDiscoveryRun,
	"ct_log":                  (*issuanceDispatcher).executeCTLogDiscoveryRun,
	"drift":                   (*issuanceDispatcher).executeDriftDiscoveryRun,
	nhi.SourceKind:            (*issuanceDispatcher).executeNHICrossSurfaceDiscoveryRun,
	oauthgrant.SourceKind:     (*issuanceDispatcher).executeOAuthGrantDiscoveryRun,
	serviceaccount.SourceKind: (*issuanceDispatcher).executeServiceAccountDiscoveryRun,
	nhibehavior.SourceKind:    (*issuanceDispatcher).executeNHIBehaviorDiscoveryRun,
	apikey.SourceKind:         (*issuanceDispatcher).executeAPIKeyOrManualDiscoveryRun,
	compromise.SourceKind:     (*issuanceDispatcher).executeCompromisedCredentialDiscoveryRun,
	// A274: a provider's managed accounts' sign-ins outside trstctl.
	pamsignin.SourceKind:            (*issuanceDispatcher).executePAMSignInDiscoveryRun,
	k8stls.SourceKind:               (*issuanceDispatcher).executeKubernetesTLSAutoIssuanceRun,
	secretscan.RepositorySourceKind: (*issuanceDispatcher).executeSecretRepositoryDiscoveryRun,
	secretscan.ThirdPartySourceKind: (*issuanceDispatcher).executeThirdPartySecretDiscoveryRun,
}

func (d *issuanceDispatcher) executeRelayOwnedDiscoveryRun(context.Context, string, store.DiscoverySource, projections.DiscoveryRunQueued) (netscan.Report, string, string, error) {
	return netscan.Report{}, "", "", errors.New("server: relay-owned discovery reached the control-plane executor")
}

// servedDiscoverySourceKinds returns the sorted catalog of source kinds the
// server can execute, derived from the executor registry rather than a
// hand-typed list.
func servedDiscoverySourceKinds() []string {
	kinds := make([]string, 0, len(discoveryRunExecutors))
	for k := range discoveryRunExecutors {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	return kinds
}

func (d *issuanceDispatcher) executeDiscoveryRun(ctx context.Context, tenantID string, src store.DiscoverySource, run projections.DiscoveryRunQueued) (netscan.Report, string, string, error) {
	if len(src.Config) > 0 {
		if err := sourcecatalog.ValidateControlFieldCase(src.Config); err != nil {
			return netscan.Report{}, "failed", "discovery source config is invalid: " + err.Error(), nil
		}
	}
	// CR-008: every env credential this source names resolves only for this tenant
	// and this source kind, toward the origins the operator bound it to.
	ctx = d.outboundCredentialScope(ctx, tenantID, src.Kind)
	ctx = context.WithValue(ctx, discoveryTenantPrivateEgressCeilingKey{}, d.tenantPrivateEgressCeiling)
	if execute, ok := discoveryRunExecutors[src.Kind]; ok {
		return execute(d, ctx, tenantID, src, run)
	}
	rep, err := d.recordManualDiscoveryFindings(ctx, tenantID, src, run.ID)
	if err != nil {
		return rep, "", "", err
	}
	if rep.Targets > 0 {
		return rep, "succeeded", "", nil
	}
	return netscan.Report{}, "failed", "no server-side connector is configured for discovery source kind " + src.Kind, nil
}

// executeAPIKeyOrManualDiscoveryRun serves the api_key kind: an
// observation-shaped config runs the served observer; an older
// manual-findings api_key source still records its supplied findings. A
// config that is neither gets a kind-specific refusal rather than the generic
// no-connector message, which read as "api_key is not served" when the real
// cause is a config that carries no observations and no findings (A0.2c).
func (d *issuanceDispatcher) executeAPIKeyOrManualDiscoveryRun(ctx context.Context, tenantID string, src store.DiscoverySource, run projections.DiscoveryRunQueued) (netscan.Report, string, string, error) {
	if apikey.UsesObservationConfig(src.Config) {
		return d.executeAPIKeyTokenDiscoveryRun(ctx, tenantID, src, run)
	}
	rep, err := d.recordManualDiscoveryFindings(ctx, tenantID, src, run.ID)
	if err != nil {
		return rep, "", "", err
	}
	if rep.Targets > 0 {
		return rep, "succeeded", "", nil
	}
	return netscan.Report{}, "failed", "api_key discovery requires either an observations config or inline findings", nil
}

func (d *issuanceDispatcher) executeCloudCertificateDiscoveryRun(ctx context.Context, tenantID string, src store.DiscoverySource, run projections.DiscoveryRunQueued) (netscan.Report, string, string, error) {
	providers, unbuilt, err := cloudCertificateProviders(ctx, src.Config)
	if err != nil {
		return netscan.Report{}, "failed", err.Error(), nil
	}
	if len(providers)+len(unbuilt) == 0 {
		return netscan.Report{}, "failed", "cloud_certificate discovery requires at least one provider", nil
	}
	if run.DryRun {
		return netscan.Report{Targets: len(providers) + len(unbuilt)}, "succeeded", "", nil
	}
	sink := cloudDiscoveryRunSink{orch: d.orch, tenantID: tenantID, runID: run.ID, sourceID: src.ID}
	discoverer := cloudcert.NewDiscoverer(sink, cloudcert.WithWorkers(4), cloudcert.WithQueue(64), cloudcert.WithBackoff(10*time.Millisecond))
	defer discoverer.Close()
	rep := discoverer.Discover(ctx, providers)
	outcomes := append([]cloudProviderOutcome(nil), unbuilt...)
	for _, o := range rep.Outcomes {
		outcomes = append(outcomes, cloudProviderOutcome{
			Provider: o.Provider, Status: o.Status, Error: orchestrator.SanitizeDiscoveryRunError(o.Error),
			RefusedOrigin: outboundcred.RefusedDestinationOrigin(o.Cause),
			Said:          orchestrator.ProviderReason(o.Cause),
		})
	}
	sortCloudProviderOutcomes(outcomes)
	failed := rep.Failed + len(unbuilt)
	out := netscan.Report{Targets: rep.Providers + len(unbuilt), Discovered: rep.Discovered, Failed: failed,
		TargetResults: cloudProviderTargetResults(outcomes)}
	status := "succeeded"
	msg := ""
	if failed > 0 {
		if rep.Discovered > 0 {
			status = "partial"
			msg = "some cloud certificate providers failed" + cloudProviderFailureSummary(outcomes)
		} else {
			status = "failed"
			msg = "all cloud certificate providers failed" + cloudProviderFailureSummary(outcomes)
		}
	}
	// Both account APIs return explicit totals, including for an empty account.
	emptyIssuedAccount := len(rep.Outcomes) == 1 && (rep.Outcomes[0].Provider == "digicert-certcentral" || rep.Outcomes[0].Provider == "sectigo-scm")
	if rep.Discovered == 0 && failed == 0 && !emptyIssuedAccount {
		status = "failed"
		msg = "cloud certificate providers returned no certificates"
	}
	return out, status, msg, nil
}

func (d *issuanceDispatcher) executeCloudSecretDiscoveryRun(ctx context.Context, tenantID string, src store.DiscoverySource, run projections.DiscoveryRunQueued) (netscan.Report, string, string, error) {
	providers, unbuilt, err := cloudSecretProviders(ctx, src.Config)
	if err != nil {
		return netscan.Report{}, "failed", err.Error(), nil
	}
	if len(providers)+len(unbuilt) == 0 {
		return netscan.Report{}, "failed", src.Kind + " discovery requires at least one provider", nil
	}
	if run.DryRun {
		return netscan.Report{Targets: len(providers) + len(unbuilt)}, "succeeded", "", nil
	}
	sink := cloudSecretDiscoveryRunSink{orch: d.orch, tenantID: tenantID, runID: run.ID, sourceID: src.ID}
	discoverer := cloudsecret.NewDiscoverer(sink, cloudsecret.WithWorkers(4), cloudsecret.WithQueue(64), cloudsecret.WithBackoff(10*time.Millisecond))
	defer discoverer.Close()
	rep := discoverer.Discover(ctx, providers)
	outcomes := append([]cloudProviderOutcome(nil), unbuilt...)
	for _, o := range rep.Outcomes {
		outcomes = append(outcomes, cloudProviderOutcome{
			Provider: o.Provider, Status: o.Status, Error: secretStoreProviderDiagnostic(o.Cause, o.Error),
			RefusedOrigin: outboundcred.RefusedDestinationOrigin(o.Cause),
			Said:          orchestrator.ProviderReason(o.Cause),
		})
	}
	sortCloudProviderOutcomes(outcomes)
	failed := rep.Failed + len(unbuilt)
	out := netscan.Report{Targets: rep.Providers + len(unbuilt), Discovered: rep.Discovered, Failed: failed,
		TargetResults: cloudProviderTargetResults(outcomes)}
	status := "succeeded"
	msg := ""
	if failed > 0 {
		if rep.Discovered > 0 {
			status = "partial"
			msg = "some cloud secret-manager providers failed" + cloudProviderFailureSummary(outcomes)
		} else {
			status = "failed"
			msg = "all cloud secret-manager providers failed" + cloudProviderFailureSummary(outcomes)
		}
	}
	if rep.Discovered == 0 && failed == 0 {
		status = "failed"
		msg = "cloud secret-manager providers returned no certificate secrets"
	}
	return out, status, msg, nil
}

func (d *issuanceDispatcher) executeCTLogDiscoveryRun(ctx context.Context, tenantID string, src store.DiscoverySource, run projections.DiscoveryRunQueued) (netscan.Report, string, string, error) {
	if d.outbox == nil {
		return netscan.Report{}, "failed", "ct_log discovery requires the served outbox", nil
	}
	logs, domains, maxBatch, client, err := ctLogDiscoverySettings(src.Config, d.tenantPrivateEgressCeiling, d.allowTestCTLogLoopbackHTTP)
	if err == nil {
		err = guardCTLogClient(d.egress, logs, client)
	}
	if err != nil {
		return netscan.Report{}, "failed", err.Error(), nil
	}
	if run.DryRun {
		return netscan.Report{Targets: len(logs)}, "succeeded", "", nil
	}
	sched := ctmonitor.NewScheduler(
		ctmonitor.NewStorePersistenceForWatchlist(d.store, domains, logs),
		ctmonitor.NewHTTPFetcherWithClient(client),
		ctmonitor.NewStoreKnownGood(d.store),
		ctmonitor.NewStoreAlerter(d.store, d.outbox),
		ctmonitor.WithMaxBatch(maxBatch),
		ctmonitor.WithMonitorOptions(ctmonitor.WithWorkers(4), ctmonitor.WithQueue(64), ctmonitor.WithBackoff(10*time.Millisecond)),
	)
	result, _ := sched.RunOnceDetailed(ctx, tenantID)
	if err := d.recordCTLogFindings(ctx, tenantID, src.ID, run.ID, result.Findings); err != nil {
		return netscan.Report{}, "", "", err
	}
	targetResults := make([]netscan.TargetResult, 0, len(result.Logs))
	for _, outcome := range result.Logs {
		targetResults = append(targetResults, netscan.TargetResult{
			Kind: "ct_log", Target: outcome.URL, Status: outcome.Status,
			Cursor: outcome.Checkpoint, Error: outcome.Error,
		})
	}
	report := netscan.Report{
		Targets: len(result.Logs), Discovered: len(result.Findings), Failed: result.FailedLogCount(),
		TargetResults: targetResults,
	}
	if result.FailedLogCount() == 0 {
		return report, "succeeded", "", nil
	}
	message := fmt.Sprintf("%d of %d CT logs failed", result.FailedLogCount(), len(result.Logs))
	for _, outcome := range result.Logs {
		if outcome.Status == ctmonitor.LogPollFailed && outcome.Error != "" {
			message += ": " + outcome.Error
			break
		}
	}
	if result.SucceededLogCount() > 0 {
		return report, "partial", message, nil
	}
	return report, "failed", message, nil
}

// cloudProviderOutcome is one provider's terminal result in a cloud discovery run.
type cloudProviderOutcome struct {
	Provider      string
	Status        string
	Error         string
	RefusedOrigin string
	// Said is what the provider itself answered.
	Said string
}

// cloudProviderTargetResults carries provider outcomes into the completion
// event as kind "cloud_provider". Provider names repeat when one source lists
// the same provider twice (two regions), so repeats are suffixed to keep every
// target result distinct.
func cloudProviderTargetResults(outcomes []cloudProviderOutcome) []netscan.TargetResult {
	if len(outcomes) == 0 {
		return nil
	}
	seen := map[string]int{}
	out := make([]netscan.TargetResult, 0, len(outcomes))
	for _, o := range outcomes {
		target := strings.TrimSpace(o.Provider)
		if target == "" {
			target = "provider"
		}
		seen[target]++
		if n := seen[target]; n > 1 {
			target = fmt.Sprintf("%s#%d", target, n)
		}
		out = append(out, netscan.TargetResult{Kind: "cloud_provider", Target: target, Status: o.Status, Error: o.Error, RefusedOrigin: o.RefusedOrigin, Said: o.Said})
	}
	return out
}

func sortCloudProviderOutcomes(outcomes []cloudProviderOutcome) {
	sort.SliceStable(outcomes, func(i, j int) bool { return outcomes[i].Provider < outcomes[j].Provider })
}

// cloudProviderFailureSummary names the failed providers (bounded) for the
// run's error text; the full list travels in the completion event.
func cloudProviderFailureSummary(outcomes []cloudProviderOutcome) string {
	var parts []string
	total := 0
	for _, o := range outcomes {
		if o.Status != "failed" {
			continue
		}
		total++
		if len(parts) >= 3 {
			continue
		}
		part := o.Provider
		if o.Error != "" {
			part += " (" + o.Error + ")"
		}
		parts = append(parts, part)
	}
	if len(parts) == 0 {
		return ""
	}
	summary := ": " + strings.Join(parts, "; ")
	if total > len(parts) {
		summary += fmt.Sprintf("; and %d more", total-len(parts))
	}
	return summary
}

func discoveryTargetResults(in []netscan.TargetResult) []store.DiscoveryTargetResult {
	if len(in) == 0 {
		return nil
	}
	out := make([]store.DiscoveryTargetResult, 0, len(in))
	for _, result := range in {
		out = append(out, store.DiscoveryTargetResult{
			Kind: result.Kind, Target: result.Target, Status: result.Status,
			Cursor: result.Cursor, Error: result.Error,
		})
	}
	return out
}

func (d *issuanceDispatcher) executeDriftDiscoveryRun(ctx context.Context, tenantID string, src store.DiscoverySource, run projections.DiscoveryRunQueued) (netscan.Report, string, string, error) {
	plan, tenantRoots, err := driftplan.ResolveForTenant(src.Config, d.driftRoots, tenantID)
	if err != nil {
		return netscan.Report{}, "failed", "drift plan is outside operator-approved roots", nil
	}
	if run.DryRun {
		return netscan.Report{Targets: len(plan.Watched)}, "succeeded", "", nil
	}
	audit := &discoveryDriftAuditor{}
	rec := &drift.Reconciler{Policy: plan.Policy, Auditor: audit,
		Detector: func(ctx context.Context, watched []drift.Watched, scope ...string) ([]drift.Finding, error) {
			return drift.DetectConfined(ctx, tenantRoots, watched, scope...)
		},
	}
	rep, err := rec.Reconcile(ctx, plan.Watched, plan.Scope...)
	if err != nil {
		return netscan.Report{}, "failed", "drift read refused or failed inside operator-approved roots", nil
	}
	if err := d.recordDriftFindings(ctx, tenantID, src.ID, run.ID, rep, audit.events); err != nil {
		return netscan.Report{}, "", "", err
	}
	if d.outbox != nil {
		for i, f := range rep.Findings {
			var ev drift.Event
			if i < len(audit.events) {
				ev = audit.events[i]
			}
			if err := d.enqueueDriftAlert(ctx, tenantID, f, ev); err != nil {
				return netscan.Report{}, "", "", err
			}
		}
	}
	return netscan.Report{Targets: len(plan.Watched), Discovered: len(rep.Findings)}, "succeeded", "", nil
}

func (d *issuanceDispatcher) executeNHICrossSurfaceDiscoveryRun(ctx context.Context, tenantID string, src store.DiscoverySource, run projections.DiscoveryRunQueued) (netscan.Report, string, string, error) {
	findings, err := nhi.Findings(src.Config)
	if err != nil {
		return netscan.Report{}, "failed", err.Error(), nil
	}
	if run.DryRun {
		return netscan.Report{Targets: len(findings)}, "succeeded", "", nil
	}
	rep := netscan.Report{Targets: len(findings)}
	for _, f := range findings {
		meta, err := json.Marshal(f.Metadata)
		if err != nil {
			return rep, "", "", err
		}
		if _, err := d.orch.RecordDiscoveryFinding(ctx, tenantID, store.DiscoveryFinding{
			RunID: run.ID, SourceID: src.ID, Kind: nhi.FindingKind, Ref: f.Ref,
			Provenance: f.Provenance, Fingerprint: f.Fingerprint,
			RiskScore: f.RiskScore, Metadata: meta,
		}); err != nil {
			return rep, "", "", err
		}
		rep.Discovered++
	}
	return rep, "succeeded", "", nil
}

func (d *issuanceDispatcher) executeOAuthGrantDiscoveryRun(ctx context.Context, tenantID string, src store.DiscoverySource, run projections.DiscoveryRunQueued) (netscan.Report, string, string, error) {
	findings, err := oauthgrant.Findings(src.Config)
	if err != nil {
		return netscan.Report{}, "failed", err.Error(), nil
	}
	abuseFindings, err := oauthgrant.AbuseFindings(src.Config)
	if err != nil {
		return netscan.Report{}, "failed", err.Error(), nil
	}
	if run.DryRun {
		return netscan.Report{Targets: len(findings)}, "succeeded", "", nil
	}
	rep := netscan.Report{Targets: len(findings)}
	for _, f := range findings {
		meta, err := json.Marshal(f.Metadata)
		if err != nil {
			return rep, "", "", err
		}
		if _, err := d.orch.RecordDiscoveryFinding(ctx, tenantID, store.DiscoveryFinding{
			RunID: run.ID, SourceID: src.ID, Kind: oauthgrant.FindingKind, Ref: f.Ref,
			Provenance: f.Provenance, Fingerprint: f.Fingerprint,
			RiskScore: f.RiskScore, Metadata: meta,
		}); err != nil {
			return rep, "", "", err
		}
		rep.Discovered++
	}
	for _, f := range abuseFindings {
		meta, err := json.Marshal(f.Metadata)
		if err != nil {
			return rep, "", "", err
		}
		if _, err := d.orch.RecordDiscoveryFinding(ctx, tenantID, store.DiscoveryFinding{
			RunID: run.ID, SourceID: src.ID, Kind: oauthgrant.AbuseFindingKind, Ref: f.Ref,
			Provenance: f.Provenance, Fingerprint: f.Fingerprint,
			RiskScore: f.RiskScore, Metadata: meta,
		}); err != nil {
			return rep, "", "", err
		}
		rep.Discovered++
	}
	return rep, "succeeded", "", nil
}

func (d *issuanceDispatcher) executeServiceAccountDiscoveryRun(ctx context.Context, tenantID string, src store.DiscoverySource, run projections.DiscoveryRunQueued) (netscan.Report, string, string, error) {
	findings, err := serviceaccount.Findings(src.Config)
	if err != nil {
		return netscan.Report{}, "failed", err.Error(), nil
	}
	if run.DryRun {
		return netscan.Report{Targets: len(findings)}, "succeeded", "", nil
	}
	rep := netscan.Report{Targets: len(findings)}
	for _, f := range findings {
		meta, err := json.Marshal(f.Metadata)
		if err != nil {
			return rep, "", "", err
		}
		if _, err := d.orch.RecordDiscoveryFinding(ctx, tenantID, store.DiscoveryFinding{
			RunID: run.ID, SourceID: src.ID, Kind: serviceaccount.FindingKind, Ref: f.Ref,
			Provenance: f.Provenance, Fingerprint: f.Fingerprint,
			RiskScore: f.RiskScore, Metadata: meta,
		}); err != nil {
			return rep, "", "", err
		}
		rep.Discovered++
	}
	return rep, "succeeded", "", nil
}

func (d *issuanceDispatcher) executeNHIBehaviorDiscoveryRun(ctx context.Context, tenantID string, src store.DiscoverySource, run projections.DiscoveryRunQueued) (netscan.Report, string, string, error) {
	findings, err := nhibehavior.Findings(src.Config)
	if err != nil {
		return netscan.Report{}, "failed", err.Error(), nil
	}
	if run.DryRun {
		return netscan.Report{Targets: len(findings)}, "succeeded", "", nil
	}
	rep := netscan.Report{Targets: len(findings)}
	for _, f := range findings {
		meta, err := json.Marshal(f.Metadata)
		if err != nil {
			return rep, "", "", err
		}
		if _, err := d.orch.RecordDiscoveryFinding(ctx, tenantID, store.DiscoveryFinding{
			RunID: run.ID, SourceID: src.ID, Kind: nhibehavior.FindingKind, Ref: f.Ref,
			Provenance: f.Provenance, Fingerprint: f.Fingerprint,
			RiskScore: f.RiskScore, Metadata: meta,
		}); err != nil {
			return rep, "", "", err
		}
		rep.Discovered++
	}
	return rep, "succeeded", "", nil
}

func (d *issuanceDispatcher) executeCompromisedCredentialDiscoveryRun(ctx context.Context, tenantID string, src store.DiscoverySource, run projections.DiscoveryRunQueued) (netscan.Report, string, string, error) {
	findings, err := compromise.Findings(src.Config)
	if err != nil {
		return netscan.Report{}, "failed", err.Error(), nil
	}
	if run.DryRun {
		return netscan.Report{Targets: len(findings)}, "succeeded", "", nil
	}
	rep := netscan.Report{Targets: len(findings)}
	for _, f := range findings {
		meta, err := json.Marshal(f.Metadata)
		if err != nil {
			return rep, "", "", err
		}
		if _, err := d.orch.RecordDiscoveryFinding(ctx, tenantID, store.DiscoveryFinding{
			RunID: run.ID, SourceID: src.ID, Kind: compromise.FindingKind, Ref: f.Ref,
			Provenance: f.Provenance, Fingerprint: f.Fingerprint,
			RiskScore: f.RiskScore, Metadata: meta,
		}); err != nil {
			return rep, "", "", err
		}
		rep.Discovered++
	}
	return rep, "succeeded", "", nil
}

func (d *issuanceDispatcher) executeAPIKeyTokenDiscoveryRun(ctx context.Context, tenantID string, src store.DiscoverySource, run projections.DiscoveryRunQueued) (netscan.Report, string, string, error) {
	findings, err := apikey.Findings(src.Config)
	if err != nil {
		return netscan.Report{}, "failed", err.Error(), nil
	}
	if run.DryRun {
		return netscan.Report{Targets: len(findings)}, "succeeded", "", nil
	}
	rep := netscan.Report{Targets: len(findings)}
	for _, f := range findings {
		meta, err := json.Marshal(f.Metadata)
		if err != nil {
			return rep, "", "", err
		}
		if _, err := d.orch.RecordDiscoveryFinding(ctx, tenantID, store.DiscoveryFinding{
			RunID: run.ID, SourceID: src.ID, Kind: f.Kind, Ref: f.Ref,
			Provenance: f.Provenance, Fingerprint: f.Fingerprint,
			RiskScore: f.RiskScore, Metadata: meta,
		}); err != nil {
			return rep, "", "", err
		}
		rep.Discovered++
	}
	return rep, "succeeded", "", nil
}

// kubernetesTLSOutcomeLimit bounds the per-resource outcomes a run's completion
// event carries; the run's error states the full count.
const kubernetesTLSOutcomeLimit = 200

// executeKubernetesTLSAutoIssuanceRun records each Ingress or Gateway TLS
// resource a source names. With an in-cluster agent bound, each resource gets a
// k8s_secret target and a requested identity. An authorized identity transition
// starts first issuance; subsequent runs report the agent's delivery. Without
// an agent, every resource is reported not delivered. The control plane never
// generates the key, so a run never reports a certificate as served for a
// resource nobody delivered to.
func (d *issuanceDispatcher) executeKubernetesTLSAutoIssuanceRun(ctx context.Context, tenantID string, src store.DiscoverySource, run projections.DiscoveryRunQueued) (netscan.Report, string, string, error) {
	findings, err := k8stls.Findings(src.Config)
	if err != nil {
		return netscan.Report{}, "failed", err.Error(), nil
	}
	delivery, err := k8stls.DeliverySettings(src.Config)
	if err != nil {
		return netscan.Report{}, "failed", err.Error(), nil
	}
	if run.DryRun {
		return netscan.Report{Targets: len(findings)}, "succeeded", "", nil
	}
	rep := netscan.Report{Targets: len(findings)}
	sharedReason := ""
	for _, f := range findings {
		meta, err := json.Marshal(f.Metadata)
		if err != nil {
			return rep, "", "", err
		}
		if _, err := d.orch.RecordDiscoveryFinding(ctx, tenantID, store.DiscoveryFinding{
			RunID: run.ID, SourceID: src.ID, Kind: k8stls.FindingKind, Ref: f.Ref,
			Provenance: f.Provenance, Fingerprint: f.Fingerprint,
			RiskScore: f.RiskScore, Metadata: meta,
		}); err != nil {
			return rep, "", "", err
		}
		rep.Discovered++
		status, reason := kubernetesTLSNotDelivered, kubernetesTLSNoClusterAgent
		if delivery.ClusterAgentID != "" && !src.PreparationAuthorized {
			reason = k8stls.PreparationGrantGuidance
		} else if delivery.ClusterAgentID != "" {
			if status, reason, err = d.deliverKubernetesTLSResource(ctx, tenantID, src, delivery, f); err != nil {
				return rep, "", "", err
			}
		}
		if status == kubernetesTLSNotDelivered {
			rep.NotDelivered++
			if rep.NotDelivered == 1 {
				sharedReason = reason
				rep.NotDeliveredNamespace = f.Namespace
			} else if sharedReason != reason {
				sharedReason = ""
			}
			if rep.NotDeliveredNamespace != f.Namespace {
				rep.NotDeliveredNamespace = ""
			}
		}
		if len(rep.TargetResults) < kubernetesTLSOutcomeLimit {
			// The status names the outcome; the error carries the reason alone.
			rep.TargetResults = append(rep.TargetResults, netscan.TargetResult{
				Kind: k8stls.FindingKind, Target: f.Ref, Status: status, Error: reason,
			})
		}
	}
	sort.SliceStable(rep.TargetResults, func(i, j int) bool { return rep.TargetResults[i].Target < rep.TargetResults[j].Target })
	if rep.NotDelivered == 0 {
		return rep, "succeeded", "", nil
	}
	summary := fmt.Sprintf("%d Kubernetes TLS resources were not delivered", rep.NotDelivered)
	if rep.NotDelivered == 1 {
		summary = "1 Kubernetes TLS resource was not delivered"
	}
	if rep.Discovered > kubernetesTLSOutcomeLimit {
		summary += fmt.Sprintf(" (the first %d are listed)", kubernetesTLSOutcomeLimit)
	}
	if sharedReason != "" {
		summary += ": " + sharedReason
	}
	return rep, "partial", summary, nil
}

func ctLogDiscoverySettings(raw json.RawMessage, ceiling []string, allowLoopbackHTTP bool) ([]string, []string, int, *http.Client, error) {
	var cfg ctLogDiscoveryConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, nil, 0, nil, fmt.Errorf("decode ct_log discovery config: %w", err)
	}
	logs := append([]string(nil), cfg.Logs...)
	if cfg.Log != "" {
		logs = append(logs, cfg.Log)
	}
	logs = cleanedUnique(logs)
	if len(logs) == 0 {
		return nil, nil, 0, nil, errors.New("ct_log discovery requires at least one log URL")
	}
	for _, logURL := range logs {
		if err := ctmonitor.ValidateLogBaseURL(logURL, allowLoopbackHTTP); err != nil {
			return nil, nil, 0, nil, err
		}
	}
	domains := append([]string(nil), cfg.WatchedDomains...)
	if cfg.Domain != "" {
		domains = append(domains, cfg.Domain)
	}
	domains = cleanedUnique(domains)
	if len(domains) == 0 {
		return nil, nil, 0, nil, errors.New("ct_log discovery requires at least one watched domain")
	}
	client := netsec.SafeClient(30 * time.Second)
	if cfg.AllowPrivateEndpoint {
		opts, err := tenantPrivateEgressSafeClientOptions(cfg.PrivateEgressCIDRs, ceiling)
		if err != nil {
			return nil, nil, 0, nil, err
		}
		for _, logURL := range logs {
			if err := validateHTTPSEgressEndpoint(logURL, true, opts); err != nil {
				return nil, nil, 0, nil, fmt.Errorf("ct_log %q: %w", logURL, err)
			}
		}
		client = netsec.SafeClientWithOptions(30*time.Second, opts)
	} else {
		for _, logURL := range logs {
			if err := netsec.ValidatePublicHTTPSURL(logURL); err != nil {
				return nil, nil, 0, nil, fmt.Errorf("ct_log %q: %w", logURL, err)
			}
		}
	}
	if err := ctmonitor.TrustLogCA(client, cfg.CABundlePEM); err != nil {
		return nil, nil, 0, nil, err
	}
	return logs, domains, cfg.MaxBatch, client, nil
}

// guardCTLogClient puts the operator's air-gap egress guard in front of a CT log
// client (M0061): with the guard enforcing, a tenant-named log host must be on the
// operator's allowlist, and the client's transport re-checks every request.
func guardCTLogClient(guard *egress.Guard, logs []string, client *http.Client) error {
	if !guard.Enabled() {
		return nil
	}
	for _, logURL := range logs {
		if err := guard.CheckURL(logURL); err != nil {
			return fmt.Errorf("ct_log %q: %w", logURL, err)
		}
	}
	client.Transport = guard.WrapTransport(client.Transport)
	return nil
}

func cleanedUnique(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

// ctFindingMetadata is a CT hit's finding metadata and risk, with the key
// verdict the monitor computed from the logged certificate (Part 4).
func ctFindingMetadata(f ctmonitor.Finding) (map[string]any, int) {
	meta := map[string]any{
		"log_url":          f.LogURL,
		"index":            f.Index,
		"subject":          f.Subject,
		"issuer":           f.Issuer,
		"serial":           f.Serial,
		"sans":             f.DNSNames,
		"ip_addresses":     f.IPAddresses,
		"not_after":        f.NotAfter,
		"matched_domain":   f.MatchedDomain,
		"authority_key_id": f.AuthorityKeyID,
		"next_step":        ctmonitor.UnexpectedNextStep,
	}
	f.Posture.AddTo(meta)
	if f.RSASPKI != "" {
		meta[keyposture.MetaRSASPKI] = f.RSASPKI
	}
	risk := discoveryRiskScore(f.NotAfter)
	if floor := f.Posture.RiskFloor(); floor > risk {
		risk = floor
	}
	return meta, risk
}

func (d *issuanceDispatcher) recordCTLogFindings(ctx context.Context, tenantID, sourceID, runID string, findings []ctmonitor.Finding) error {
	for _, f := range findings {
		metaMap, risk := ctFindingMetadata(f)
		meta, err := discovery.EncodeFindingMetadata(metaMap)
		if err != nil {
			return err
		}
		ref := f.MatchedDomain
		if len(f.DNSNames) > 0 {
			ref = f.DNSNames[0]
		} else if len(f.IPAddresses) > 0 {
			ref = f.IPAddresses[0]
		}
		if _, err := d.orch.RecordDiscoveryFinding(ctx, tenantID, store.DiscoveryFinding{
			RunID: runID, SourceID: sourceID, Kind: "ct_unexpected_issuance", Ref: ref,
			Provenance: "ct:" + f.LogURL, Fingerprint: f.Fingerprint,
			RiskScore: risk, Metadata: meta,
		}); err != nil {
			return err
		}
	}
	return nil
}

type discoveryDriftAuditor struct {
	events []drift.Event
}

func (a *discoveryDriftAuditor) Record(e drift.Event) {
	a.events = append(a.events, e)
}

func (d *issuanceDispatcher) recordDriftFindings(ctx context.Context, tenantID, sourceID, runID string, rep drift.Report, events []drift.Event) error {
	for i, f := range rep.Findings {
		var ev drift.Event
		if i < len(events) {
			ev = events[i]
		}
		meta, err := json.Marshal(map[string]any{
			"type":                           string(f.Type),
			"path":                           f.Watched.Path,
			"class":                          f.Watched.Class,
			"found_at":                       f.FoundAt,
			"actual_mode":                    fileModeString(f.ActualMode),
			"detail":                         nonempty(f.Detail, ev.Detail),
			"policy_mode":                    string(ev.Mode),
			"blocked":                        ev.Blocked,
			"remediated":                     ev.Remediated,
			"permission_detection_supported": rep.PermissionDetectionSupported,
		})
		if err != nil {
			return err
		}
		if _, err := d.orch.RecordDiscoveryFinding(ctx, tenantID, store.DiscoveryFinding{
			RunID: runID, SourceID: sourceID, Kind: "credential_drift", Ref: f.Watched.Path,
			Provenance: "drift:" + f.Watched.Path, Fingerprint: f.Watched.Fingerprint,
			RiskScore: driftRiskScore(f.Type), Metadata: meta,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (d *issuanceDispatcher) enqueueDriftAlert(ctx context.Context, tenantID string, f drift.Finding, ev drift.Event) error {
	payload, err := json.Marshal(notify.Alert{
		Kind:     notify.KindCredentialDrift,
		TenantID: tenantID,
		Subject:  f.Watched.Path,
		Severity: driftAlertSeverity(f.Type),
		Detail:   driftAlertDetail(f, ev),
	})
	if err != nil {
		return err
	}
	idem := "drift:" + f.Watched.Path + ":" + string(f.Type) + ":" + f.Watched.Fingerprint
	return d.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := d.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
			TenantID: tenantID, Destination: notify.DestinationDrift, IdempotencyKey: idem, Payload: payload,
		})
		return err
	})
}

func driftAlertSeverity(kind drift.Type) string {
	switch kind {
	case drift.Deleted, drift.Replaced, drift.PermissionChanged:
		return notify.AlertSeverityCritical
	default:
		return notify.AlertSeverityWarning
	}
}

func driftAlertDetail(f drift.Finding, ev drift.Event) string {
	cause := strings.TrimSpace(nonempty(f.Detail, ev.Detail))
	if cause == "" {
		switch f.Type {
		case drift.Deleted:
			cause = "declared file is missing"
		case drift.Replaced:
			cause = "content differs from the declared fingerprint"
		case drift.PermissionChanged:
			cause = "permissions differ from the declared mode"
		case drift.Relocated:
			cause = "declared content moved to " + f.FoundAt
		default:
			cause = "declared state differs from the target"
		}
	}
	return fmt.Sprintf("%s drift (%s) for %s: %s", f.Watched.Class, f.Type, f.Watched.Path, cause)
}

func driftRiskScore(t drift.Type) int {
	switch t {
	case drift.Deleted, drift.Replaced:
		return 80
	case drift.PermissionChanged:
		return 70
	case drift.Relocated:
		return 60
	default:
		return 50
	}
}

func fileModeString(m os.FileMode) string {
	if m == 0 {
		return ""
	}
	return fmt.Sprintf("%04o", m.Perm())
}

// cloudCertificateProviders builds the source's providers. A provider that
// cannot be built (an unset credential reference, a rejected endpoint) becomes a
// named failed outcome instead of aborting the run, so the providers that are
// configured correctly still enumerate and the run says which one is broken.
func cloudCertificateProviders(ctx context.Context, raw json.RawMessage) ([]cloudcert.Provider, []cloudProviderOutcome, error) {
	var cfg cloudCertificateDiscoveryConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, nil, fmt.Errorf("decode cloud_certificate discovery config: %w", err)
	}
	providers := make([]cloudcert.Provider, 0, len(cfg.Providers))
	var unbuilt []cloudProviderOutcome
	for i, p := range cfg.Providers {
		provider, err := cloudCertificateProvider(ctx, p)
		if err != nil {
			unbuilt = append(unbuilt, cloudProviderOutcome{Provider: cloudProviderLabel(p.Provider, i), Status: "failed", Error: err.Error()})
			continue
		}
		providers = append(providers, provider)
	}
	return providers, unbuilt, nil
}

func cloudSecretProviders(ctx context.Context, raw json.RawMessage) ([]cloudsecret.Provider, []cloudProviderOutcome, error) {
	cfg, _, err := cloudsecret.DecodeSourceConfig(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("decode cloud_secret discovery config: %w", err)
	}
	providers := make([]cloudsecret.Provider, 0, len(cfg.Providers))
	var unbuilt []cloudProviderOutcome
	for i, p := range cfg.Providers {
		provider, err := cloudSecretProvider(ctx, p)
		if err != nil {
			unbuilt = append(unbuilt, cloudProviderOutcome{Provider: cloudProviderLabel(p.Provider, i), Status: "failed", Error: err.Error()})
			continue
		}
		providers = append(providers, provider)
	}
	return providers, unbuilt, nil
}

// cloudProviderLabel names a provider that never got as far as Name().
func cloudProviderLabel(provider string, index int) string {
	if label := strings.TrimSpace(provider); label != "" {
		return label
	}
	return fmt.Sprintf("provider %d", index)
}

func cloudSecretProvider(ctx context.Context, p cloudSecretProviderConfig) (cloudsecret.Provider, error) {
	if p.GenericHighEntropy && !p.InspectContent {
		return nil, cloudsecret.ErrGenericHighEntropyNeedsInspection
	}
	switch strings.TrimSpace(p.Provider) {
	case "aws-secrets-manager":
		region := strings.TrimSpace(p.Region)
		if region == "" {
			return nil, errors.New("aws-secrets-manager region is required")
		}
		endpoint := strings.TrimSpace(p.Endpoint)
		if endpoint == "" {
			endpoint = "https://secretsmanager." + region + ".amazonaws.com"
		}
		client, err := discoveryCloudHTTPClient(ctx, endpoint, p.AllowPrivateEndpoint, p.PrivateEgressCIDRs)
		if err != nil {
			return nil, err
		}
		accessKeyID, err := resolveBoundCredentialRef(ctx, p.AccessKeyIDRef, client)
		if err != nil {
			return nil, fmt.Errorf("resolve access_key_id_ref: %w", err)
		}
		secretAccessKey, err := resolveBoundCredentialBytesRef(ctx, p.SecretAccessKeyRef, client)
		if err != nil {
			return nil, fmt.Errorf("resolve secret_access_key_ref: %w", err)
		}
		defer secret.Wipe(secretAccessKey)
		sessionToken, err := resolveOptionalBoundCredentialBytesRef(ctx, p.SessionTokenRef, client)
		if err != nil {
			return nil, fmt.Errorf("resolve session_token_ref: %w", err)
		}
		defer secret.Wipe(sessionToken)
		return awssmdisc.New(awssmdisc.Config{
			Region: region, Endpoint: endpoint, AccessKeyID: accessKeyID,
			SecretAccessKey: secretAccessKey, SessionToken: sessionToken,
			TagKey: p.TagKey, TagValue: p.TagValue, NamePrefix: p.NamePrefix,
			InspectContent: p.InspectContent, GenericHighEntropy: p.GenericHighEntropy, HTTPClient: client,
		})
	case "gcp-secret-manager":
		project := strings.TrimSpace(p.Project)
		if project == "" {
			return nil, errors.New("gcp-secret-manager project is required")
		}
		endpoint := strings.TrimSpace(p.Endpoint)
		client := netsec.SafeClient(30 * time.Second)
		if endpoint != "" {
			var err error
			client, err = discoveryCloudHTTPClient(ctx, endpoint, p.AllowPrivateEndpoint, p.PrivateEgressCIDRs)
			if err != nil {
				return nil, err
			}
		} else {
			rememberDiscoverySourceEndpoint(ctx, "https://secretmanager.googleapis.com")
		}
		token, err := resolveBoundCredentialRef(ctx, p.TokenRef, client)
		if err != nil {
			return nil, fmt.Errorf("resolve token_ref: %w", err)
		}
		return gcpsmdisc.New(gcpsmdisc.Config{
			Project: project, Endpoint: endpoint, Token: cloudcert.StaticToken(token),
			LabelKey: p.LabelKey, LabelValue: p.LabelValue, NamePrefix: p.NamePrefix,
			InspectContent: p.InspectContent, GenericHighEntropy: p.GenericHighEntropy, HTTPClient: client,
		})
	case "azure-key-vault":
		vaultURL := strings.TrimSpace(p.VaultURL)
		if vaultURL == "" {
			return nil, errors.New("azure-key-vault vault_url is required")
		}
		client, err := discoveryCloudHTTPClient(ctx, vaultURL, p.AllowPrivateEndpoint, p.PrivateEgressCIDRs)
		if err != nil {
			return nil, err
		}
		token, err := resolveBoundCredentialRef(ctx, p.TokenRef, client)
		if err != nil {
			return nil, fmt.Errorf("resolve token_ref: %w", err)
		}
		return azurekvsecretdisc.New(azurekvsecretdisc.Config{
			VaultURL: vaultURL, APIVersion: p.APIVersion, Token: cloudcert.StaticToken(token),
			TagKey: p.TagKey, TagValue: p.TagValue, NamePrefix: p.NamePrefix,
			InspectContent: p.InspectContent, GenericHighEntropy: p.GenericHighEntropy, HTTPClient: client,
		})
	case "hashicorp-vault", "vault":
		vaultURL := strings.TrimSpace(p.VaultURL)
		if vaultURL == "" {
			return nil, errors.New("hashicorp-vault vault_url is required")
		}
		client, err := discoveryCloudHTTPClient(ctx, vaultURL, p.AllowPrivateEndpoint, p.PrivateEgressCIDRs)
		if err != nil {
			return nil, err
		}
		token, err := resolveBoundCredentialRef(ctx, p.TokenRef, client)
		if err != nil {
			return nil, fmt.Errorf("resolve token_ref: %w", err)
		}
		return vaultkvdisc.New(vaultkvdisc.Config{
			VaultURL: vaultURL, Mount: p.Mount, PathPrefix: p.PathPrefix, Token: cloudcert.StaticToken(token),
			TagKey: p.TagKey, TagValue: p.TagValue, NamePrefix: p.NamePrefix,
			InspectContent: p.InspectContent, GenericHighEntropy: p.GenericHighEntropy, HTTPClient: client,
		})
	default:
		if provider, ok, err := secretStoreProvider(ctx, p); ok {
			return provider, err
		}
		return nil, fmt.Errorf("unsupported cloud secret-manager provider %q", p.Provider)
	}
}

func cloudCertificateProvider(ctx context.Context, p cloudCertificateProviderConfig) (cloudcert.Provider, error) {
	switch strings.TrimSpace(p.Provider) {
	case "digicert-certcentral":
		return newCertCentralDiscovery(ctx, p)
	case "sectigo-scm":
		return newSectigoDiscovery(ctx, p)
	case "aws-acm":
		region := strings.TrimSpace(p.Region)
		if region == "" {
			return nil, errors.New("aws-acm region is required")
		}
		endpoint := strings.TrimSpace(p.Endpoint)
		if endpoint == "" {
			endpoint = "https://acm." + region + ".amazonaws.com"
		}
		client, err := discoveryCloudHTTPClient(ctx, endpoint, p.AllowPrivateEndpoint, p.PrivateEgressCIDRs)
		if err != nil {
			return nil, err
		}
		accessKeyID, err := resolveBoundCredentialRef(ctx, p.AccessKeyIDRef, client)
		if err != nil {
			return nil, fmt.Errorf("resolve access_key_id_ref: %w", err)
		}
		secretAccessKey, err := resolveBoundCredentialRef(ctx, p.SecretAccessKeyRef, client)
		if err != nil {
			return nil, fmt.Errorf("resolve secret_access_key_ref: %w", err)
		}
		sessionToken, err := resolveOptionalBoundCredentialRef(ctx, p.SessionTokenRef, client)
		if err != nil {
			return nil, fmt.Errorf("resolve session_token_ref: %w", err)
		}
		return acmdisc.New(acmdisc.Config{
			Region: region, Endpoint: endpoint, AccessKeyID: accessKeyID,
			SecretAccessKey: secretAccessKey, SessionToken: sessionToken, HTTPClient: client,
		})
	case "azure-keyvault":
		vaultURL := strings.TrimSpace(p.VaultURL)
		if vaultURL == "" {
			return nil, errors.New("azure-keyvault vault_url is required")
		}
		client, err := discoveryCloudHTTPClient(ctx, vaultURL, p.AllowPrivateEndpoint, p.PrivateEgressCIDRs)
		if err != nil {
			return nil, err
		}
		token, err := resolveBoundCredentialRef(ctx, p.TokenRef, client)
		if err != nil {
			return nil, fmt.Errorf("resolve token_ref: %w", err)
		}
		return kvdisc.New(kvdisc.Config{VaultURL: vaultURL, Token: cloudcert.StaticToken(token), HTTPClient: client})
	case "gcp-certmanager":
		project := strings.TrimSpace(p.Project)
		location := strings.TrimSpace(p.Location)
		if project == "" || location == "" {
			return nil, errors.New("gcp-certmanager project and location are required")
		}
		endpoint := strings.TrimSpace(p.Endpoint)
		client := netsec.SafeClient(30 * time.Second)
		if endpoint != "" {
			var err error
			client, err = discoveryCloudHTTPClient(ctx, endpoint, p.AllowPrivateEndpoint, p.PrivateEgressCIDRs)
			if err != nil {
				return nil, err
			}
		} else {
			rememberDiscoverySourceEndpoint(ctx, "https://certificatemanager.googleapis.com")
		}
		token, err := resolveBoundCredentialRef(ctx, p.TokenRef, client)
		if err != nil {
			return nil, fmt.Errorf("resolve token_ref: %w", err)
		}
		return gcmdisc.New(gcmdisc.Config{Project: project, Location: location, Endpoint: endpoint, Token: cloudcert.StaticToken(token), HTTPClient: client})
	default:
		return nil, fmt.Errorf("unsupported cloud certificate provider %q", p.Provider)
	}
}

type discoveryTenantPrivateEgressCeilingKey struct{}

// Only the source's selected endpoints enter diagnostic authority. A URL
// learned from a provider response can still be refused by the pin, but
// that refusal carries no authority to display the remote hostname.
func discoveryCloudHTTPClient(ctx context.Context, endpoint string, allowPrivate bool, privateCIDRs []string) (*http.Client, error) {
	// Signed requests and tokens must not cross a network in the clear.
	if err := api.RefuseCloudPlainHTTP(endpoint); err != nil {
		return nil, err
	}
	ceiling, _ := ctx.Value(discoveryTenantPrivateEgressCeilingKey{}).([]string)
	client, err := tenantCloudHTTPClient(endpoint, allowPrivate, privateCIDRs, ceiling)
	if err == nil {
		rememberDiscoverySourceEndpoint(ctx, endpoint)
	}
	return client, err
}

func cloudHTTPClient(endpoint string, allowPrivate bool, privateCIDRs []string) (*http.Client, error) {
	if strings.TrimSpace(endpoint) == "" {
		return nil, errors.New("cloud provider endpoint is required")
	}
	if allowPrivate {
		opts, err := privateEgressSafeClientOptions(privateCIDRs)
		if err != nil {
			return nil, err
		}
		if err := validateHTTPSEgressEndpoint(endpoint, true, opts); err != nil {
			return nil, err
		}
		return netsec.SafeClientWithOptions(30*time.Second, opts), nil
	}
	if err := validateHTTPSEgressEndpoint(endpoint, false, netsec.SafeClientOptions{}); err != nil {
		return nil, err
	}
	return netsec.SafeClient(30 * time.Second), nil
}

func privateEgressSafeClientOptions(cidrs []string) (netsec.SafeClientOptions, error) {
	opts := netsec.SafeClientOptions{}
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		prefix, err := netsec.ParsePrivateEgressPrefix(raw)
		if err != nil {
			// A legacy stored integration may contain a noncanonical or
			// non-private range. Ignore that entry so delivery retains only
			// valid private destinations; new writes are rejected at admission.
			continue
		}
		opts.AllowPrivateCIDRs = append(opts.AllowPrivateCIDRs, prefix)
	}
	if len(opts.AllowPrivateCIDRs) == 0 {
		return opts, errors.New("private endpoint egress requires private_egress_cidrs")
	}
	return opts, nil
}

func tenantPrivateEgressSafeClientOptions(cidrs, ceiling []string) (netsec.SafeClientOptions, error) {
	prefixes, err := netsec.PrivateEgressWithinCeiling(cidrs, ceiling)
	if err != nil {
		return netsec.SafeClientOptions{}, err
	}
	return netsec.SafeClientOptions{AllowPrivateCIDRs: prefixes}, nil
}

func tenantCloudHTTPClient(endpoint string, allowPrivate bool, cidrs, ceiling []string) (*http.Client, error) {
	if allowPrivate {
		if _, err := tenantPrivateEgressSafeClientOptions(cidrs, ceiling); err != nil {
			return nil, err
		}
	}
	return cloudHTTPClient(endpoint, allowPrivate, cidrs)
}

func validateHTTPSEgressEndpoint(endpoint string, allowPrivate bool, opts netsec.SafeClientOptions) error {
	if !allowPrivate {
		return netsec.ValidatePublicHTTPSURL(endpoint)
	}
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil {
		return fmt.Errorf("%w: malformed outbound endpoint", netsec.ErrSSRFBlocked)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%w: outbound endpoint must use http or https", netsec.ErrSSRFBlocked)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("%w: outbound endpoint is missing a host", netsec.ErrSSRFBlocked)
	}
	if u.Scheme == "https" {
		return netsec.ValidatePublicHTTPSURLWithOptions(endpoint, opts)
	}
	return nil
}

func (d *issuanceDispatcher) recordManualDiscoveryFindings(ctx context.Context, tenantID string, src store.DiscoverySource, runID string) (netscan.Report, error) {
	var cfg manualDiscoveryConfig
	if err := json.Unmarshal(src.Config, &cfg); err != nil {
		return netscan.Report{}, fmt.Errorf("decode discovery findings config: %w", err)
	}
	rep := netscan.Report{Targets: len(cfg.Findings)}
	for _, f := range cfg.Findings {
		f.Kind = strings.TrimSpace(f.Kind)
		f.Ref = strings.TrimSpace(f.Ref)
		if f.Kind == "" || f.Ref == "" || api.ReservedManualFindingKind(f.Kind) {
			// N0038: collector-owned kinds are never recorded from a manual
			// config, including one saved before the API refused them.
			rep.Failed++
			continue
		}
		if f.Provenance == "" {
			f.Provenance = src.Kind + ":" + f.Ref
		}
		if len(f.Metadata) == 0 {
			f.Metadata = json.RawMessage(`{}`)
		}
		if _, err := d.orch.RecordDiscoveryFinding(ctx, tenantID, store.DiscoveryFinding{
			RunID: runID, SourceID: src.ID, Kind: f.Kind, Ref: f.Ref, Provenance: f.Provenance,
			Fingerprint: f.Fingerprint, RiskScore: f.RiskScore, Metadata: f.Metadata,
		}); err != nil {
			return rep, err
		}
		rep.Discovered++
	}
	return rep, nil
}

// secretRepositoryRunStatus is partial when findings were rejected or the
// scanner kept only its first secretscan.MaxFindingsPerRun findings (M0062):
// the dropped ones were not scanned clean.
func secretRepositoryRunStatus(rep netscan.Report, truncated bool) string {
	if rep.Failed > 0 || truncated {
		return "partial"
	}
	return "succeeded"
}

func secretRepositoryRunMessage(rep netscan.Report, truncated bool) string {
	switch {
	case truncated:
		return fmt.Sprintf("the scan reported more than %d findings; only the first %d were recorded", secretscan.MaxFindingsPerRun, secretscan.MaxFindingsPerRun)
	case rep.Failed > 0:
		return "some secret repository findings were rejected"
	case rep.Discovered == 0:
		return "secret repository scan completed with no findings"
	}
	return ""
}

// discoveryRunDeadline bounds one run that the control plane does itself: reading an
// account and recording what it holds. A run that needs longer continues from what it
// recorded when it is retried.
const discoveryRunDeadline = 16 * time.Minute

// secretRepositoryRunDeadline bounds one secret-repository run end to end:
// clone, scan and recording up to secretscan.MaxFindingsPerRun findings (M0062).
const secretRepositoryRunDeadline = 15 * time.Minute

func (d *issuanceDispatcher) executeSecretRepositoryDiscoveryRun(ctx context.Context, tenantID string, src store.DiscoverySource, run projections.DiscoveryRunQueued) (netscan.Report, string, string, error) {
	ctx, cancel := context.WithTimeout(ctx, secretRepositoryRunDeadline)
	defer cancel()
	if d.secretRepoScanner == nil {
		return netscan.Report{}, "failed", "secret repository scanner is not configured", nil
	}
	var cfg secretscan.RepositoryScanConfig
	if err := json.Unmarshal(src.Config, &cfg); err != nil {
		return netscan.Report{}, "", "", fmt.Errorf("decode secret repository source config: %w", err)
	}
	var hookPrivateCIDRs []string
	// A source row is durable tenant-authored data. Never let an older row's
	// file: reference, or a forged hook reference, select a worker credential.
	if cfg.ConfiguredHookID != "" {
		hook, ok := d.repoHookClones[cfg.ConfiguredHookID]
		origin, originErr := secretscan.HTTPSCloneOrigin(cfg.CloneURL)
		if !ok || originErr != nil || origin != hook.CloneOrigin ||
			hook.TenantID != tenantID || hook.Provider != cfg.Provider || cfg.CredentialRef != "" || cfg.CredentialAdmissionVersion != 0 {
			return netscan.Report{}, "failed", "repository hook clone authorization no longer matches operator configuration", nil
		}
		cfg.CredentialRef = hook.CloneCredentialRef
		cfg.CredentialUsername = hook.CloneCredentialUsername
		hookPrivateCIDRs = hook.ClonePrivateEgressCIDRs
	} else if cfg.CredentialRef != "" {
		if cfg.CredentialAdmissionVersion != 1 {
			return netscan.Report{}, "failed", "repository credential source predates read authorization; resubmit the scan", nil
		}
		if _, err := credref.Parse(cfg.CredentialRef); err != nil {
			return netscan.Report{}, "failed", "repository credential_ref must be a canonical secret:// reference", nil
		}
		if _, err := secretscan.HTTPSCloneOrigin(cfg.CloneURL); err != nil {
			return netscan.Report{}, "failed", "repository credential_ref needs an https clone_url", nil
		}
	}
	egress := secretscan.RepositoryCloneEgress{}
	if cfg.AllowPrivateClone {
		ceiling := d.repoPrivateEgressCeiling
		if cfg.ConfiguredHookID != "" {
			if cfg.PrivateEgressAdmissionVersion != 2 || !slices.Equal(cfg.PrivateEgressCIDRs, hookPrivateCIDRs) {
				return netscan.Report{}, "failed", "repository hook private egress no longer matches operator configuration", nil
			}
			ceiling = hookPrivateCIDRs
		} else if cfg.PrivateEgressAdmissionVersion != 1 {
			return netscan.Report{}, "failed", "repository private egress source predates permission admission; resubmit the scan", nil
		}
		var err error
		egress, err = secretscan.RepositoryCloneEgressFromCIDRs(cfg.PrivateEgressCIDRs, ceiling)
		if err != nil {
			return netscan.Report{}, "failed", "repository clone target is outside allowed HTTPS egress", nil
		}
	} else if len(cfg.PrivateEgressCIDRs) != 0 || cfg.PrivateEgressAdmissionVersion != 0 {
		return netscan.Report{}, "failed", "repository private egress source is inconsistent", nil
	}
	// Open a checked credential for this clone alone and destroy it afterward.
	var cred *secretscan.RepositoryCredential
	if ref := strings.TrimSpace(cfg.CredentialRef); ref != "" && strings.TrimSpace(cfg.CheckoutPath) == "" {
		if d.repoCredentials == nil {
			return netscan.Report{}, "failed", "repository credential references are not configured", nil
		}
		buf, err := d.repoCredentials(ctx, tenantID, ref)
		if err != nil {
			return netscan.Report{}, "failed", "the repository's credential_ref could not be opened", nil
		}
		defer buf.Destroy()
		user := strings.TrimSpace(cfg.CredentialUsername)
		if user == "" {
			user = secretscan.DefaultRepositoryUsername(cfg.Provider)
		}
		cred = &secretscan.RepositoryCredential{Username: user, Secret: buf.Bytes()}
	}
	target, err := secretscan.PrepareRepositoryTargetWithCredentialEgress(ctx, cfg, cred, egress)
	if err != nil {
		if errors.Is(err, secretscan.ErrRepositoryTargetRequired) || errors.Is(err, secretscan.ErrRepositoryUnsafeCloneURL) ||
			errors.Is(err, secretscan.ErrRepositoryCredentialNeedsHTTPS) || errors.Is(err, secretscan.ErrRepositoryUnsafeRef) ||
			errors.Is(err, secretscan.ErrRepositoryEgressBlocked) {
			return netscan.Report{}, "failed", err.Error(), nil
		}
		if cred != nil {
			// A refused or unreachable private clone fails the run, said
			// without the host's answer, which could echo the request.
			return netscan.Report{}, "failed", "the private repository could not be cloned with its credential_ref", nil
		}
		return netscan.Report{}, "", "", err
	}
	defer target.Cleanup()
	scanner := d.secretRepoScanner
	if target.Mode != "clone_url" {
		scanner, err = secretScannerForTenant(scanner, tenantID)
		if err != nil {
			return netscan.Report{}, "failed", "tenant repository scan root is unavailable", nil
		}
	}
	scan := scanner.Scan
	if cloner, ok := scanner.(cloneSecretScanner); ok && target.Mode == "clone_url" {
		// The clone sits in a temporary directory trstctl just made, outside
		// the operator's scan roots; that directory alone is this scan's root.
		scan = cloner.ScanClone
	}
	report, err := scan(ctx, target.Path)
	if errors.Is(err, secretscan.ErrInvalidScanTarget) {
		return netscan.Report{}, "failed", "repository checkout path is outside the configured scan roots or is not scannable", nil
	}
	if err != nil {
		return netscan.Report{}, "", "", err
	}
	// Q6-L4: a finding that holds a live decoy's value is the decoy.
	var known []secretscan.KnownValue
	if d.decoyValues != nil {
		if known, err = d.decoyValues(ctx, tenantID); err != nil {
			return netscan.Report{}, "", "", err
		}
		defer secretscan.WipeKnownValues(known)
	}
	// M0062: validity, leaked-credential and decoy matching share one read of
	// each finding's file.
	fileCache := secretscan.NewFileCache()
	defer fileCache.Close()
	checkCtx := validity.WithFileReader(ctx, fileCache.Read)
	rep := netscan.Report{Targets: len(report.Findings)}
	for _, f := range report.Findings {
		f.RuleID = strings.TrimSpace(f.RuleID)
		f.File = strings.TrimSpace(f.File)
		if f.RuleID == "" || f.File == "" {
			rep.Failed++
			continue
		}
		ref := f.CredentialRef
		if ref == "" {
			ref = f.RuleID + "@" + f.File
		}
		repoFields := map[string]any{
			"scanner":        report.Scanner,
			"engine_version": report.EngineVersion,
			"rules_active":   report.RulesActive,
			"provider":       cfg.Provider,
			"repository":     cfg.Repository,
			"ref":            cfg.Ref,
			"commit_sha":     cfg.CommitSHA,
			"event":          cfg.Event,
			"mode":           target.Mode,
			"rule_id":        f.RuleID,
			"file":           f.File,
			"line":           f.Line,
		}
		if checked := d.secretValidity(checkCtx, target.Path, f); checked != nil {
			repoFields["validity"] = checked
		}
		// A172-L1: the same credential stored in a secret store shares this.
		if c, ok := leakedCredentialFrom(fileCache, target.Path, f); ok {
			repoFields["credential_fingerprint"], repoFields["credential_rule"] = c.Fingerprint, c.Rule
		}
		risk := 95
		if decoy, ok := fileCache.MatchKnownValue(target.Path, f.File, f.Line, known); ok {
			repoFields["known_decoy"] = map[string]string{"id": decoy.ID, "name": decoy.Name}
			risk = secretscan.KnownDecoyRiskScore
		}
		// A174-L5: a scan with an annotation connection records where the
		// credential sits, so it can be written back through code scanning.
		object := repositoryFileObject(cfg, target.Path, f)
		if object != nil {
			repoFields["provider_object"], repoFields["annotation_provider"] = object, cfg.AnnotationProvider()
		}
		meta, err := json.Marshal(repoFields)
		if err != nil {
			return rep, "", "", err
		}
		recorded, err := d.orch.RecordDiscoveryFinding(ctx, tenantID, store.DiscoveryFinding{
			RunID:       run.ID,
			SourceID:    src.ID,
			Kind:        "leaked_secret",
			Ref:         ref,
			Provenance:  secretscan.RepositorySourceKind + ":" + cfg.Provider + ":" + cfg.Repository + ":" + f.File,
			Fingerprint: firstNonEmpty(f.Fingerprint, ref),
			RiskScore:   risk,
			Metadata:    json.RawMessage(meta),
		})
		if err != nil {
			return rep, "", "", err
		}
		if err := d.autoAnnotateAt(ctx, tenantID, cfg.Annotation, cfg.AnnotationProvider(), recorded, f.RuleID, object); err != nil {
			return rep, "", "", err
		}
		rep.Discovered++
	}
	// P6-L5: every leak moved out of this source has its history residue
	// re-checked against this clone.
	d.recheckMovedSecretResidue(ctx, tenantID, src.ID, run.ID, cfg, cred, target)
	return rep, secretRepositoryRunStatus(rep, report.Truncated), secretRepositoryRunMessage(rep, report.Truncated), nil
}

func (d *issuanceDispatcher) executeThirdPartySecretDiscoveryRun(ctx context.Context, tenantID string, src store.DiscoverySource, run projections.DiscoveryRunQueued) (netscan.Report, string, string, error) {
	if d.secretRepoScanner == nil {
		return netscan.Report{}, "failed", "third-party secret scanner is not configured", nil
	}
	var cfg secretscan.ThirdPartyScanConfig
	if err := json.Unmarshal(src.Config, &cfg); err != nil {
		return netscan.Report{}, "", "", fmt.Errorf("decode third-party secret source config: %w", err)
	}
	cfg.Provider = secretscan.NormalizeThirdPartyProvider(cfg.Provider)
	if cfg.Provider == "" {
		return netscan.Report{}, "failed", "third-party secret scan provider is unsupported", nil
	}
	var (
		target    secretscan.ThirdPartyTarget
		collected scancollect.Result
		err       error
	)
	if cfg.Collect != nil {
		// N6: the content is read from the provider, not an export.
		target, collected, err = collectThirdParty(ctx, cfg)
		if errors.Is(err, scancollect.ErrRefused) {
			return netscan.Report{}, "failed", nativeCollectionRefusalDiagnostic(err), nil
		}
	} else {
		target, err = secretscan.PrepareThirdPartyTarget(cfg)
		if errors.Is(err, secretscan.ErrThirdPartyTargetRequired) {
			return netscan.Report{}, "failed", err.Error(), nil
		}
	}
	if err != nil {
		return netscan.Report{}, "", "", err
	}
	defer target.Cleanup()
	scanner := d.secretRepoScanner
	if target.Mode == "artifact_path" {
		scanner, err = secretScannerForTenant(scanner, tenantID)
		if err != nil {
			return netscan.Report{}, "failed", "tenant artifact scan root is unavailable", nil
		}
	}
	var files secretscan.ThirdPartyArtifactAccess
	if target.Mode == "artifact_path" {
		var ok bool
		files, ok = scanner.(secretscan.ThirdPartyArtifactAccess)
		if !ok {
			return netscan.Report{}, "failed", "root-confined secret scan file access is unavailable", nil
		}
		for _, path := range []string{target.Path, cfg.SignaturePath} {
			if path == "" {
				continue
			}
			if err := files.ValidateLocalTarget(path); err != nil {
				return netscan.Report{}, "failed", "artifact path is outside configured scan roots or is not a regular file", nil
			}
		}
	}
	// scanPath is what the scan and every later read use. A signed artifact is
	// copied once into a private directory and verified there (M0055), so a
	// swap of the original cannot change what the findings describe.
	scanPath := target.Path
	var (
		signature secretscan.ArtifactSignatureEvidence
		staged    bool
	)
	if _, canStage := files.(secretscan.ThirdPartyArtifactStager); canStage && target.Mode == "artifact_path" &&
		strings.TrimSpace(cfg.SignaturePath) != "" && strings.TrimSpace(cfg.SignerPublicKeyPEM) != "" {
		copyOf, ev, stageErr := secretscan.StageVerifiedThirdPartyArtifact(ctx, cfg, target.Path, files)
		if stageErr != nil {
			return netscan.Report{}, "failed", "artifact signature verification refused the scan: " + stageErr.Error(), nil
		}
		defer copyOf.Cleanup()
		scanPath, signature, staged = copyOf.Path, ev, true
	} else {
		var sigErr error
		signature, sigErr = secretscan.VerifyThirdPartyArtifactSignature(ctx, cfg, target.Path, files)
		if sigErr != nil {
			// Nothing was read as scan input: a failing or missing required
			// signature stops the run before the scanner opens the artifact.
			return netscan.Report{}, "failed", "artifact signature verification refused the scan: " + sigErr.Error(), nil
		}
	}
	scan := scanner.Scan
	if cloner, ok := scanner.(cloneSecretScanner); ok && (target.Mode == "collected" || staged) {
		// A collection or a private copy sits in a temporary directory trstctl
		// just made, outside the operator's scan roots; that path alone is
		// this scan's root.
		scan = cloner.ScanClone
	}
	report, err := scan(ctx, scanPath)
	if err != nil {
		return netscan.Report{}, "", "", err
	}
	// M0055: without a private copy, the signature covered the bytes read
	// before the scan. Re-hash now and refuse the run, rather than label
	// findings from other content as signature_verified.
	if !staged {
		if err := signature.ConfirmUnchanged(ctx, target.Path, files); err != nil {
			if errors.Is(err, secretscan.ErrArtifactChangedDuringScan) {
				return netscan.Report{}, "failed", "the artifact changed after its signature was verified; the scan was refused", nil
			}
			return netscan.Report{}, "", "", err
		}
	}
	// Q6-L4: a finding that holds a live decoy's value is the decoy.
	var known []secretscan.KnownValue
	if d.decoyValues != nil {
		if known, err = d.decoyValues(ctx, tenantID); err != nil {
			return netscan.Report{}, "", "", err
		}
		defer secretscan.WipeKnownValues(known)
	}
	// M0062: validity, leaked-credential and decoy matching share one read of
	// each finding's file.
	fileCache := secretscan.NewFileCache()
	defer fileCache.Close()
	checkCtx := validity.WithFileReader(ctx, fileCache.Read)
	rep := netscan.Report{Targets: len(report.Findings)}
	for _, f := range report.Findings {
		f.RuleID = strings.TrimSpace(f.RuleID)
		f.File = strings.TrimSpace(f.File)
		if f.RuleID == "" || f.File == "" {
			rep.Failed++
			continue
		}
		ref := f.CredentialRef
		if ref == "" {
			ref = f.RuleID + "@" + f.File
		}
		fields := map[string]any{
			"capability":         "CAP-SCAN-04",
			"scanner":            report.Scanner,
			"engine_version":     report.EngineVersion,
			"rules_active":       report.RulesActive,
			"provider":           cfg.Provider,
			"source":             cfg.Source,
			"artifact_kind":      cfg.ArtifactKind,
			"event":              cfg.Event,
			"mode":               target.Mode,
			"rule_id":            f.RuleID,
			"file":               f.File,
			"line":               f.Line,
			"signature_verified": signature.Verified,
			"signer_key_sha256":  signature.SignerKeySHA256,
		}
		if cfg.Collect != nil {
			fields["collected_items"], fields["collected_bytes"], fields["collection_truncated"] = collected.Items, collected.Bytes, collected.Truncated
		}
		if checked := d.secretValidity(checkCtx, scanPath, f); checked != nil {
			fields["validity"] = checked
		}
		// A172-L1: the same credential stored in a secret store shares this.
		if c, ok := leakedCredentialFrom(fileCache, scanPath, f); ok {
			fields["credential_fingerprint"], fields["credential_rule"] = c.Fingerprint, c.Rule
		}
		risk := 95
		if decoy, ok := fileCache.MatchKnownValue(scanPath, f.File, f.Line, known); ok {
			fields["known_decoy"] = map[string]string{"id": decoy.ID, "name": decoy.Name}
			risk = secretscan.KnownDecoyRiskScore
		}
		object := thirdPartyFindingObject(cfg, scanPath, f)
		if cfg.Collect != nil {
			// A collected CI log's run or job, or a collected image, is the
			// finding's object (N6).
			if fromPath, ok := scancollect.ObjectForPath(f.File); ok {
				object = fromPath
			} else if object == nil && len(collected.Object) > 0 {
				object = collected.Object
			}
		}
		if object != nil {
			fields["provider_object"], fields["annotation_provider"] = object, cfg.AnnotationProvider()
			// P14: a secret posted in Slack, or (OD-4) Teams, is linked to
			// the poster's owner.
			if email := object["user_email"]; (object["kind"] == "slack_message" || object["kind"] == "teams_message") && email != "" {
				if ownerID, err := d.ownerForEmail(ctx, tenantID, email); err != nil {
					return rep, "", "", err
				} else if ownerID != "" {
					fields["owner_id"] = ownerID
				}
			}
		}
		meta, err := json.Marshal(fields)
		if err != nil {
			return rep, "", "", err
		}
		recorded, err := d.orch.RecordDiscoveryFinding(ctx, tenantID, store.DiscoveryFinding{
			RunID:       run.ID,
			SourceID:    src.ID,
			Kind:        "leaked_secret",
			Ref:         ref,
			Provenance:  secretscan.ThirdPartySourceKind + ":" + cfg.Provider + ":" + cfg.Source + ":" + f.File,
			Fingerprint: firstNonEmpty(f.Fingerprint, ref),
			RiskScore:   risk,
			Metadata:    json.RawMessage(meta),
		})
		if err != nil {
			return rep, "", "", err
		}
		if err := d.autoAnnotate(ctx, tenantID, cfg, recorded, f.RuleID, object); err != nil {
			return rep, "", "", err
		}
		rep.Discovered++
	}
	status := "succeeded"
	msg := ""
	if rep.Failed > 0 {
		status = "partial"
		msg = "some third-party secret findings were rejected"
	}
	if rep.Discovered == 0 && rep.Failed == 0 {
		msg = "third-party secret scan completed with no findings"
	}
	switch note := secretscan.RemoveThirdPartyArtifactAfterScan(cfg, files); note {
	case "":
	case string(netscan.ArtifactRemoved):
		rep.ArtifactCleanup = netscan.ArtifactRemoved
	default:
		rep.ArtifactCleanup = netscan.ArtifactRemovalFailed
	}
	return rep, status, msg, nil
}

func nativeCollectionRefusalDiagnostic(err error) string {
	var status *scancollect.HTTPStatusError
	var missing *missingEnvironmentCredential
	switch {
	case errors.As(err, &status):
		return fmt.Sprintf("HTTP %d", status.StatusCode)
	case errors.Is(err, scancollect.ErrPageOrigin):
		return orchestrator.DiscoveryCollectionPageOrigin
	case errors.As(err, &missing):
		return missing.Error()
	case errors.Is(err, outboundcred.ErrNotBound):
		return err.Error()
	default:
		return "native collection refused: check the source configuration and provider access, then rerun"
	}
}

func discoveryRunTerminal(status string) bool {
	return status == "succeeded" || status == "partial" || status == "failed"
}

type cloudDiscoveryRunSink struct {
	orch     *orchestrator.Orchestrator
	tenantID string
	runID    string
	sourceID string
}

type cloudSecretDiscoveryRunSink struct {
	orch     *orchestrator.Orchestrator
	tenantID string
	runID    string
	sourceID string
}

// cloudFindingMetadata is a cloud-discovered certificate's finding metadata
// and risk: the inventory facts plus the key verdict (Part 4), rated from the
// bytes the provider returned; a certificate whose bytes did not come back is
// rated from what was recorded.
func cloudFindingMetadata(f cloudcert.Found) (map[string]any, int) {
	meta := map[string]any{
		"provider":         f.Provider,
		"resource_id":      f.ResourceID,
		"location":         f.Location,
		"subject":          f.Cert.Subject,
		"issuer":           f.Cert.Issuer,
		"serial":           f.Cert.SerialNumber,
		"sans":             sansOf(f.Cert),
		"not_before":       f.Cert.NotBefore,
		"not_after":        f.Cert.NotAfter,
		"key_algorithm":    f.Cert.KeyAlgorithm,
		"public_key_bits":  f.Cert.PublicKeyBits,
		"is_ca":            f.Cert.IsCA,
		"spki_sha256":      f.Cert.SPKISHA256,
		"authority_key_id": f.Cert.AuthorityKeyID,
	}
	if f.ProviderCertificateID != "" {
		meta["provider_certificate_id"] = f.ProviderCertificateID
	}
	verdict, err := keyposture.RateCertificateBytes(f.Raw)
	if err != nil {
		verdict = keyposture.RateReportedIdentity(f.Cert.SPKISHA256, f.Cert.SHA256Fingerprint, f.Cert.AuthorityKeyID, f.Cert.Issuer)
	}
	verdict.AddTo(meta)
	if rsaKey := keyposture.RSASPKIMetadata(f.Raw); rsaKey != "" {
		meta[keyposture.MetaRSASPKI] = rsaKey
	}
	risk := discoveryRiskScore(f.Cert.NotAfter)
	if floor := verdict.RiskFloor(); floor > risk {
		risk = floor
	}
	return meta, risk
}

// keptCloudCertificateBytes returns the leaf a cloud provider returned, when
// its bytes hash to the certificate it listed, and the issuers it returned
// after it, bounded as a sweep's are (B13-L1). Anything else keeps nothing.
func keptCloudCertificateBytes(f cloudcert.Found) ([]byte, projections.ScannedCertificateChainObserved) {
	chain := projections.ScannedCertificateChainObserved{LeafFingerprint: strings.ToLower(f.Cert.SHA256Fingerprint)}
	ders, err := certinfo.CertificateChainDER(f.Raw)
	if err != nil || len(ders) == 0 || len(ders[0]) > netscan.MaxKeptCertificateBytes || crypto.SHA256Hex(ders[0]) != chain.LeafFingerprint {
		return nil, chain
	}
	for _, der := range ders[1:] {
		if len(chain.Issuers) == netscan.MaxKeptIssuers || len(der) > netscan.MaxKeptCertificateBytes {
			break
		}
		chain.Issuers = append(chain.Issuers, projections.ScannedChainIssuerDER{SHA256: crypto.SHA256Hex(der), CertificateDER: der})
	}
	return ders[0], chain
}

func (s cloudDiscoveryRunSink) Record(ctx context.Context, f cloudcert.Found) error {
	metaMap, risk := cloudFindingMetadata(f)
	meta, err := discovery.EncodeFindingMetadata(metaMap)
	if err != nil {
		return err
	}
	nb, na := f.Cert.NotBefore, f.Cert.NotAfter
	location := f.ResourceID
	if location == "" {
		location = f.Location
	}
	// B13-L1: with probe_scanned_certificates on, a cloud listing keeps the
	// certificate it returned, and the issuers returned after it, as a TLS
	// sweep does (A211), so revocation health can probe it.
	var leafDER []byte
	var chain projections.ScannedCertificateChainObserved
	if s.orch.KeepsScannedCertificateChains() {
		leafDER, chain = keptCloudCertificateBytes(f)
	}
	if _, err := s.orch.RecordCertificate(ctx, s.tenantID, store.Certificate{
		Subject: f.Cert.Subject, SANs: sansOf(f.Cert), Issuer: f.Cert.Issuer,
		Serial: f.Cert.SerialNumber, Fingerprint: f.Cert.SHA256Fingerprint,
		KeyAlgorithm: f.Cert.KeyAlgorithm, NotBefore: &nb, NotAfter: &na,
		DeploymentLocation: location, Source: "discovery:cloud:" + f.Provider, CertificateDER: leafDER,
	}); err != nil {
		return err
	}
	if len(chain.Issuers) > 0 {
		if err := s.orch.RecordScannedCertificateChainWithEventID(ctx, s.tenantID,
			orchestrator.DiscoveryRelayEventID(s.tenantID, s.runID, "cloud-chain\x00"+f.Provider+"\x00"+location+"\x00"+chain.LeafFingerprint), chain); err != nil {
			return err
		}
	}
	_, err = s.orch.RecordDiscoveryFinding(ctx, s.tenantID, store.DiscoveryFinding{
		RunID: s.runID, SourceID: s.sourceID, Kind: "x509_certificate", Ref: location,
		Provenance: "cloud:" + f.Provider + ":" + location, Fingerprint: f.Cert.SHA256Fingerprint,
		RiskScore: risk, Metadata: meta,
	})
	return err
}

func (s cloudSecretDiscoveryRunSink) Record(ctx context.Context, f cloudsecret.Found) error {
	location := f.ResourceID
	if location == "" {
		location = f.SecretName
	}
	if f.Kind == cloudsecret.FindingKindAPIKey {
		return s.recordCredential(ctx, location, f)
	}
	if f.Kind == cloudsecret.FindingKindSecretResource {
		metaMap := map[string]any{
			"provider": f.Provider, "resource_id": f.ResourceID, "secret_name": f.SecretName,
			"location": f.Location, "content_inspected": false,
		}
		for k, v := range f.Metadata {
			metaMap[k] = v
		}
		meta, err := discovery.EncodeFindingMetadata(metaMap)
		if err != nil {
			return err
		}
		_, err = s.orch.RecordDiscoveryFinding(ctx, s.tenantID, store.DiscoveryFinding{
			RunID: s.runID, SourceID: s.sourceID, Kind: cloudsecret.FindingKindSecretResource, Ref: location,
			Provenance: f.Provenance, Fingerprint: crypto.SHA256Hex([]byte(f.Provider + "\x00" + location)),
			RiskScore: 10, Metadata: meta,
		})
		return err
	}
	metaMap := map[string]any{
		"provider":        f.Provider,
		"resource_id":     f.ResourceID,
		"secret_name":     f.SecretName,
		"location":        f.Location,
		"subject":         f.Cert.Subject,
		"issuer":          f.Cert.Issuer,
		"serial":          f.Cert.SerialNumber,
		"sans":            sansOf(f.Cert),
		"not_before":      f.Cert.NotBefore,
		"not_after":       f.Cert.NotAfter,
		"key_algorithm":   f.Cert.KeyAlgorithm,
		"public_key_bits": f.Cert.PublicKeyBits,
		"is_ca":           f.Cert.IsCA,
	}
	for k, v := range f.Metadata {
		metaMap[k] = v
	}
	meta, err := discovery.EncodeFindingMetadata(metaMap)
	if err != nil {
		return err
	}
	nb, na := f.Cert.NotBefore, f.Cert.NotAfter
	if _, err := s.orch.RecordCertificate(ctx, s.tenantID, store.Certificate{
		Subject: f.Cert.Subject, SANs: sansOf(f.Cert), Issuer: f.Cert.Issuer,
		Serial: f.Cert.SerialNumber, Fingerprint: f.Cert.SHA256Fingerprint,
		KeyAlgorithm: f.Cert.KeyAlgorithm, NotBefore: &nb, NotAfter: &na,
		DeploymentLocation: location, Source: "discovery:cloud-secret:" + f.Provider,
	}); err != nil {
		return err
	}
	_, err = s.orch.RecordDiscoveryFinding(ctx, s.tenantID, store.DiscoveryFinding{
		RunID: s.runID, SourceID: s.sourceID, Kind: cloudsecret.FindingKindCertificate, Ref: location,
		Provenance: f.Provenance, Fingerprint: f.Cert.SHA256Fingerprint,
		RiskScore: discoveryRiskScore(f.Cert.NotAfter), Metadata: meta,
	})
	return err
}

func discoveryRiskScore(notAfter time.Time) int {
	switch {
	case notAfter.IsZero():
		return 50
	case time.Until(notAfter) < 7*24*time.Hour:
		return 80
	case time.Until(notAfter) < 30*24*time.Hour:
		return 40
	default:
		return 10
	}
}

// secretValidity checks a finding's secret where the scan found it, while the
// scanned tree still exists (P14; GitHub, GitLab, Slack, Entra and Google
// since P14-L1). It returns nil without a checker, or for a rule no enabled
// provider's check covers; the value itself is never kept.
func (d *issuanceDispatcher) secretValidity(ctx context.Context, root string, f secretscan.Finding) map[string]any {
	if d.validity == nil {
		return nil
	}
	res, ok := d.validity.CheckFinding(ctx, f.RuleID, root, f.File, f.Line, f.Column)
	if !ok {
		return nil
	}
	return map[string]any{"provider": res.Provider, "state": res.State, "detail": res.Detail, "checked_at": res.CheckedAt}
}

// ownerForEmail is the tenant's one owner with this mailbox, or "" when none
// or several match.
func (d *issuanceDispatcher) ownerForEmail(ctx context.Context, tenantID, email string) (string, error) {
	owners, err := d.store.ListOwnersByEmails(ctx, tenantID, []string{email})
	if err != nil {
		return "", err
	}
	match := ""
	for _, owner := range owners {
		if strings.EqualFold(strings.TrimSpace(owner.Email), strings.TrimSpace(email)) {
			if match != "" {
				return "", nil
			}
			match = owner.ID
		}
	}
	return match, nil
}
