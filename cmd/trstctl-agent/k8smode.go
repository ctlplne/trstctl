// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent"
	"trstctl.com/trstctl/internal/agent/k8s"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/buildinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// k8sOptions configures the dedicated Kubernetes issuer controller.
type k8sOptions struct {
	issuer          string // cert-manager issuerRef name to bridge (empty disables the bridge)
	group           string // cert-manager issuerRef group
	controller      bool   // run the trstctl Issuer/ClusterIssuer CRD controller
	signerURL       string // control-plane issuance URL the bridge forwards CSRs to
	signerTokenFile string // file containing the API token for the signer URL
	// signerTokenSecret is namespace/name/key of the Secret behind that file, named in
	// messages so that an operator knows what to replace.
	signerTokenSecret string
	reconcileEvery    time.Duration
	resync            time.Duration // the controller's full re-check beyond its watches
	trustRollouts     bool          // apply TrustBundles the control plane rolls out here
	trustNamespaces   string        // exact local list for namespaced TrustBundle targets
	// csrApprover lets the issuing CA approve or deny native CSRs for trstctl
	// signer names (A195); off leaves approval to a Kubernetes approver.
	csrApprover bool
	// csrApproverRequesters are the Kubernetes users and "group:NAME" groups
	// whose CertificateSigningRequests the approver may approve.
	csrApproverRequesters []string
}

func (k k8sOptions) validateIssuerConfig() error {
	if k.controller && k.issuer != "" {
		return fmt.Errorf("cert-manager signing modes cannot combine --cert-manager-controller with --cert-manager-issuer")
	}
	if k.issuer == "" && !k.controller {
		if k.signerURL != "" || k.signerTokenFile != "" {
			return fmt.Errorf("cert-manager signer flags require --cert-manager-controller or --cert-manager-issuer")
		}
		return nil
	}
	if k.signerURL == "" || k.signerTokenFile == "" {
		return fmt.Errorf("cert-manager integration requires --bridge-signer-url and --bridge-signer-token-file")
	}
	endpoint, err := url.Parse(k.signerURL)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return fmt.Errorf("cert-manager issuance URL must be HTTPS without credentials, query, or fragment")
	}
	if k.reconcileEvery <= 0 {
		return fmt.Errorf("cert-manager reconcile interval must be positive")
	}
	if k.controller && k.resync < 0 {
		return fmt.Errorf("the Kubernetes controller resync interval must not be negative")
	}
	if k.csrApprover && !k.controller {
		return fmt.Errorf("--k8s-csr-approver requires --cert-manager-controller")
	}
	if k.csrApprover && len(k.csrApproverRequesters) == 0 {
		return fmt.Errorf("--k8s-csr-approver requires --k8s-csr-approver-requesters: the approver decides only by the CA profile, so name the Kubernetes users or groups (as group:NAME) it may approve")
	}
	if !k.csrApprover && len(k.csrApproverRequesters) > 0 {
		return fmt.Errorf("--k8s-csr-approver-requesters requires --k8s-csr-approver")
	}
	return nil
}

// runKubernetes bootstraps a controller identity kept on its local volume and
// reconciles trstctl Issuer/ClusterIssuer/Certificate resources, cert-manager
// CertificateRequests, and native Kubernetes CertificateSigningRequests.
func runKubernetes(ctx context.Context, o agentOptions, k k8sOptions) error {
	if err := k.validateIssuerConfig(); err != nil {
		return err
	}
	trustPolicy, err := k8s.ParseTrustDistributionPolicy(k.trustRollouts, k.trustNamespaces)
	if err != nil {
		return err
	}
	client, err := k8s.InCluster()
	if err != nil {
		return err
	}

	caPEM, err := os.ReadFile(o.caBundle)
	if err != nil {
		return fmt.Errorf("read CA bundle: %w", err)
	}
	token, err := bootstrapTokenForRun(o, caPEM)
	if err != nil {
		return err
	}
	defer secret.Wipe(token)
	enrollClient, err := enrollmentHTTPClientFromFile(o.caBundle, caPEM)
	if err != nil {
		return fmt.Errorf("build enrollment TLS trust: %w", err)
	}
	enroller := enrollmentEnroller(o, enrollClient)
	serverName := o.serverName
	if serverName == "" {
		serverName = o.commonName
	}
	a, err := bootstrapAgent(ctx, o, agent.Config{
		CommonName: o.commonName, BootstrapToken: token,
		KeyPath: o.keyPath, CertPath: o.certPath,
		ServerName: serverName, ServerCAPEM: caPEM, RefreshBefore: o.rotateEvery,
		Version: buildinfo.Version(),
	}, enroller)
	if err != nil {
		return err
	}

	var bridge *k8s.Bridge
	var issuerController *k8s.IssuerController
	switch {
	case k.issuer == "" && !k.controller:
		// No cert-manager integration configured.
	default:
		if _, err := os.Stat(k.signerTokenFile); err != nil {
			return fmt.Errorf("read cert-manager signer token: %w", err)
		}
		signer := k8s.NewHTTPSigner(k.signerURL, enrollClient, k8s.WithBearerTokenFile(k.signerTokenFile), k8s.WithTokenEnd(signerTokenEndNotice(k.signerTokenFile, os.Stderr)))
		if k.issuer != "" {
			bridge = k8s.NewBridge(client, signer, k.issuer, k.group)
			fmt.Printf("trstctl-agent: cert-manager bridge active for issuer %q\n", k.issuer)
		}
		if k.controller {
			issuerController, err = k8s.NewIssuerController(client, signer, k.group, k.signerURL, trustPolicy)
			if err != nil {
				return err
			}
			issuerController.WithTokenSecret(k.signerTokenSecret)
			issuerController.WithLogger(func(format string, args ...any) {
				fmt.Fprintf(os.Stderr, "trstctl-agent: "+format+"\n", args...)
			})
			fmt.Printf("trstctl-agent: trstctl Issuer/ClusterIssuer/Certificate controller active for group %q\n", k.group)
			if k.csrApprover {
				issuerController.WithCSRApprover(signer).WithCSRRequesters(k.csrApproverRequesters)
				fmt.Printf("trstctl-agent: native CSRs for %s/* signer names are approved or denied by the issuing CA's profile\n", k.group)
			}
		}
	}

	if bridge == nil && issuerController == nil {
		<-ctx.Done()
		return nil
	}
	if issuerController != nil {
		channel := &controllerChannel{agent: a, server: o.serverAddr}
		if err := channel.connect(); err != nil {
			return err
		}
		defer channel.keep(ctx, o.rotateEvery)()
		return runKubernetesController(ctx, client, issuerController, channel, k)
	}

	ticker := time.NewTicker(k.reconcileEvery)
	defer ticker.Stop()
	reconcile := func() {
		n, err := bridge.Reconcile(ctx, client.Namespace())
		if err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent: cert-manager bridge reconcile:", err)
		} else if n > 0 {
			fmt.Printf("trstctl-agent: reconciled %d Kubernetes certificate request(s)\n", n)
		}
	}
	reconcile()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			reconcile()
		}
	}
}

// signerTokenEndNotice says once a day that the token in file has to be replaced.
func signerTokenEndNotice(file string, out io.Writer) func(time.Time) {
	var mu sync.Mutex
	var last time.Time
	return func(end time.Time) {
		mu.Lock()
		defer mu.Unlock()
		if !last.IsZero() && time.Since(last) < 24*time.Hour {
			return
		}
		last = time.Now()
		_, _ = fmt.Fprintf(out, "trstctl-agent: the API token in %s ends %s; put a new one there before then, or this cluster gets no more certificates\n", file, end.UTC().Format(time.RFC3339))
	}
}

// runKubernetesController runs the cluster-scoped controller event-driven:
// informers watch its resources and a work queue converges each object as it
// changes, re-checking everything every k.resync and reporting posture after
// each burst of changes and every k.reconcileEvery.
//
// The dedicated Deployment uses a coordination.k8s.io Lease to coordinate
// watches across replacement pods. A follower takes over within one lease
// duration when the holder stops.
func runKubernetesController(ctx context.Context, client *k8s.Client, controller *k8s.IssuerController, channel *controllerChannel, k k8sOptions) error {
	// A control plane from before the too_many failure code refuses a report that carries it.
	// The controller then says reconcile_failed, which every version knows, and goes on
	// doing so.
	var olderControlPlane atomic.Bool
	opts := k8s.RunOptions{
		ClusterID: client.ClusterID(), ReportEvery: k.reconcileEvery, Resync: k.resync,
		Report: func(ctx context.Context, report k8s.ControllerPostureReport) error {
			response, err := channel.client.Load().ReportKubernetesPosture(ctx, transportKubernetesPostureReport(report, olderControlPlane.Load()))
			if err != nil && !olderControlPlane.Load() && status.Code(err) == codes.InvalidArgument && reportsTooMany(report) {
				response, err = channel.client.Load().ReportKubernetesPosture(ctx, transportKubernetesPostureReport(report, true))
				if err == nil {
					olderControlPlane.Store(true)
					fmt.Fprintln(os.Stderr, "trstctl-agent: the control plane does not know the too_many failure code; reporting reconcile_failed instead")
				}
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, "trstctl-agent: Kubernetes posture report:", err)
				return err
			}
			// The control plane answers with the TrustBundles it is rolling
			// out to this cluster; the controller's watch distributes them and
			// the next report proves them.
			if !k.trustRollouts || len(response.DesiredTrustBundles) == 0 {
				return nil
			}
			desired := make([]k8s.DesiredTrustBundle, 0, len(response.DesiredTrustBundles))
			for _, bundle := range response.DesiredTrustBundles {
				desired = append(desired, k8s.DesiredTrustBundle{
					RolloutID: bundle.RolloutID, Name: bundle.Name, CABundlePEM: bundle.CABundlePEM, BundleSHA256: bundle.BundleSHA256,
					ConfigMapName: bundle.ConfigMapName, Key: bundle.Key, Namespaces: bundle.Namespaces,
				})
			}
			if n, err := controller.ApplyDesiredTrustBundles(ctx, desired); err != nil {
				fmt.Fprintln(os.Stderr, "trstctl-agent: Kubernetes trust rollout:", err)
			} else if n > 0 {
				fmt.Printf("trstctl-agent: applied %d rolled-out TrustBundle(s)\n", n)
			}
			return nil
		},
	}
	lease := k8s.NewLease(client, k8sControllerLeaseName, k.leaseIdentity())
	leaseWarned := false
	var stop context.CancelFunc
	var stopped chan struct{}
	halt := func() {
		if stop != nil {
			stop()
			<-stopped
			stop, stopped = nil, nil
		}
	}
	defer halt()
	renew := time.NewTicker(k8s.LeaseRenewInterval)
	defer renew.Stop()
	for {
		leading, err := lease.Acquire(ctx)
		if err != nil {
			if !leaseWarned {
				fmt.Fprintln(os.Stderr, "trstctl-agent: leader election unavailable, reconciling without it:", err)
				leaseWarned = true
			}
			leading = true
		}
		switch {
		case leading && stop == nil:
			runCtx, cancel := context.WithCancel(ctx)
			stop, stopped = cancel, make(chan struct{})
			go func(done chan struct{}) {
				defer close(done)
				if err := controller.Run(runCtx, opts); err != nil {
					fmt.Fprintln(os.Stderr, "trstctl-agent: Kubernetes controller:", err)
				}
			}(stopped)
			fmt.Println("trstctl-agent: leading the Kubernetes controller")
		case !leading && stop != nil:
			halt()
			fmt.Println("trstctl-agent: lost the Kubernetes controller lease; following")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-renew.C:
		}
	}
}

// k8sControllerLeaseName is the coordination.k8s.io Lease the DaemonSet's pods
// contend for before running the cluster-scoped controller.
const k8sControllerLeaseName = "trstctl-agent-issuer-controller"

// leaseIdentity identifies this pod in the lease. POD_NAME comes from the
// downward API in the shipped DaemonSet; the hostname is the same value in
// practice and the fallback keeps a hand-run agent working.
func (k k8sOptions) leaseIdentity() string {
	if name := strings.TrimSpace(os.Getenv("POD_NAME")); name != "" {
		return name
	}
	if host, err := os.Hostname(); err == nil && host != "" {
		return host
	}
	return "trstctl-agent"
}

func reportsTooMany(report k8s.ControllerPostureReport) bool {
	for _, section := range []k8s.PostureSection{report.CertificateSigning, report.CertificateRequests, report.NativeCertificates, report.TrustBundles} {
		if section.FailureCode == k8s.FailureTooMany {
			return true
		}
	}
	return false
}

// transportKubernetesPostureReport is the wire form of a report. For a control plane that
// does not know the too_many failure code, that code becomes reconcile_failed.
func transportKubernetesPostureReport(report k8s.ControllerPostureReport, olderControlPlane bool) *transport.KubernetesPostureRequest {
	convert := func(section k8s.PostureSection) transport.KubernetesPostureSection {
		resources := make([]transport.KubernetesPostureResource, 0, len(section.Resources))
		for _, resource := range section.Resources {
			resources = append(resources, transport.KubernetesPostureResource{
				Namespace: resource.Namespace, Name: resource.Name, UID: resource.UID,
				ResourceVersion: resource.ResourceVersion, State: resource.State,
				Reason: resource.Reason, PublicHash: resource.PublicHash,
				ParentUID: resource.ParentUID, ParentName: resource.ParentName,
			})
		}
		out := transport.KubernetesPostureSection{Complete: section.Complete, FailureCode: section.FailureCode, Resources: resources, Total: section.Total}
		if olderControlPlane && out.FailureCode == k8s.FailureTooMany {
			out.FailureCode, out.Total = "reconcile_failed", 0
		}
		return out
	}
	return &transport.KubernetesPostureRequest{
		ReportID: report.ReportID, ClusterID: report.ClusterID,
		ReconcileIntervalSeconds: report.ReconcileIntervalSeconds,
		CertificateSigning:       convert(report.CertificateSigning), TrustBundles: convert(report.TrustBundles),
		CertificateRequests: ptrKubernetesPostureSection(convert(report.CertificateRequests)),
		NativeCertificates:  ptrKubernetesPostureSection(convert(report.NativeCertificates)),
	}
}

func ptrKubernetesPostureSection(section transport.KubernetesPostureSection) *transport.KubernetesPostureSection {
	return &section
}
