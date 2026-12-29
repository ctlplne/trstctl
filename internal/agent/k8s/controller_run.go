// SPDX-License-Identifier: BUSL-1.1

package k8s

import (
	"context"
	"errors"
	"maps"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// RunOptions configures the event-driven controller.
type RunOptions struct {
	// ClusterID identifies the cluster in posture reports.
	ClusterID string
	// Report receives each posture report: one once a burst of changes has
	// been processed, and a heartbeat every ReportEvery.
	// It returns nil once the control plane has accepted the report.
	Report func(context.Context, ControllerPostureReport) error
	// ReportEvery is the posture heartbeat, and the reconcile interval the
	// control plane judges staleness by. Zero means thirty seconds.
	ReportEvery time.Duration
	// Resync re-queues every object this often, catching what no watch event
	// reports, such as a deleted certificate Secret. Zero means ten minutes.
	Resync time.Duration
	// Workers is how many objects are processed at once (never the same
	// object twice). Zero means two.
	Workers int
}

// permanentError marks a failure that retrying cannot fix (an invalid spec);
// the object is retried when it changes, not on a timer.
type permanentError struct{ err error }

func (e permanentError) Error() string { return e.err.Error() }
func (e permanentError) Unwrap() error { return e.err }

func permanent(err error) error { return permanentError{err: err} }

// Work-queue key prefixes. Kubernetes names cannot contain "/", so the text
// after the first "/" is the object's cache key.
const (
	keyIssuers     = "issuers"
	keyRequest     = "request/"
	keyCertificate = "certificate/"
	keyCSR         = "csr/"
	keyBundle      = "bundle/"
)

// Posture sections, as reported.
const (
	sectionCSR          = "csr"
	sectionRequests     = "requests"
	sectionCertificates = "certificates"
	sectionBundles      = "bundles"
)

// controllerRuntime is the informer/work-queue form of IssuerController: each
// resource's informer turns watch events into object keys, and workers
// converge one object per key with the same per-object functions the full
// Reconcile pass uses.
type controllerRuntime struct {
	c     *IssuerController
	opts  RunOptions
	queue *workQueue

	clusterIssuers, issuers, requests, certificates, csrs, bundles *informer
	configMaps                                                     []*informer

	mu                            sync.Mutex
	clusterConfigs, issuerConfigs map[string]issuerConfig
	issuersSynced                 bool
	posture                       map[string]map[string]PostureResource
	failing                       map[string]map[string]bool
	// delivered holds, per section, the objects (by UID and version) of reports that the
	// control plane accepted in this run.
	delivered map[string]map[string]struct{}
	changed   bool
}

// Run converges trstctl issuers, cert-manager CertificateRequests, trstctl
// Certificates, native CertificateSigningRequests and TrustBundles as their
// watch events arrive, until ctx ends. It is the event-driven alternative to
// calling Reconcile on a timer.
func (c *IssuerController) Run(ctx context.Context, opts RunOptions) error {
	if opts.ReportEvery <= 0 {
		opts.ReportEvery = 30 * time.Second
	}
	if opts.Resync <= 0 {
		opts.Resync = 10 * time.Minute
	}
	if opts.Workers <= 0 {
		opts.Workers = 2
	}
	rt := &controllerRuntime{
		c: c, opts: opts, queue: newWorkQueue(time.Second, 5*time.Minute),
		posture:   map[string]map[string]PostureResource{sectionCSR: {}, sectionRequests: {}, sectionCertificates: {}, sectionBundles: {}},
		failing:   map[string]map[string]bool{sectionCSR: {}, sectionRequests: {}, sectionCertificates: {}, sectionBundles: {}},
		delivered: map[string]map[string]struct{}{sectionCSR: {}, sectionRequests: {}, sectionCertificates: {}, sectionBundles: {}},
	}
	c.token.mu.Lock()
	c.token.changed = func() { rt.queue.add(keyIssuers) }
	c.token.mu.Unlock()
	issuersChanged := func(string, map[string]any) { rt.queue.add(keyIssuers) }
	prefixed := func(prefix string) func(string, map[string]any) {
		return func(key string, _ map[string]any) { rt.queue.add(prefix + key) }
	}
	rt.clusterIssuers = newInformer(c.client, clusterIssuerCollectionPath(), "", issuersChanged)
	rt.issuers = newInformer(c.client, issuerCollectionPath(""), "", issuersChanged)
	rt.requests = newInformer(c.client, "/apis/cert-manager.io/v1/certificaterequests", "", prefixed(keyRequest))
	rt.certificates = newInformer(c.client, nativeCertificateCollectionPath(""), "", prefixed(keyCertificate))
	rt.csrs = newInformer(c.client, certificateSigningRequestsPath(), "", prefixed(keyCSR))
	rt.bundles = newInformer(c.client, trustBundleCollectionPath(), "", prefixed(keyBundle))
	// Observe only namespaces the local trust policy admits. Each namespace
	// needs its own opt-in list/watch grant; a cluster-wide ConfigMap read is
	// outside the controller's storage boundary.
	namespaces := make([]string, 0, len(c.trustPolicy.namespaces))
	for namespace := range c.trustPolicy.namespaces {
		namespaces = append(namespaces, namespace)
	}
	sort.Strings(namespaces)
	for _, namespace := range namespaces {
		rt.configMaps = append(rt.configMaps, newInformer(c.client, configMapCollectionPath(namespace), "app.kubernetes.io/managed-by=trstctl-agent",
			func(_ string, obj map[string]any) {
				meta, _ := obj["metadata"].(map[string]any)
				labels, _ := meta["labels"].(map[string]any)
				if bundle, _ := labels["trstctl.com/trust-bundle"].(string); bundle != "" {
					rt.queue.add(keyBundle + bundle)
				}
			}))
	}
	return rt.run(ctx)
}

func (rt *controllerRuntime) informers() []*informer {
	return append([]*informer{rt.clusterIssuers, rt.issuers, rt.requests, rt.certificates, rt.csrs, rt.bundles}, rt.configMaps...)
}

func (rt *controllerRuntime) run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() {
		cancel()
		rt.queue.shutDown()
		wg.Wait()
	}()
	for _, inf := range rt.informers() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			inf.run(ctx)
		}()
	}
	rt.queue.add(keyIssuers)
	for range rt.opts.Workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				key, ok := rt.queue.get()
				if !ok {
					return
				}
				rt.process(ctx, key)
				rt.queue.done(key)
			}
		}()
	}

	resync := time.NewTicker(rt.opts.Resync)
	defer resync.Stop()
	heartbeat := time.NewTicker(rt.opts.ReportEvery)
	defer heartbeat.Stop()
	settle := time.NewTicker(time.Second)
	defer settle.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-resync.C:
			rt.enqueueAll()
		case <-heartbeat.C:
			rt.report(ctx)
		case <-settle.C:
			if rt.queue.idle() && rt.takeChanged() {
				rt.report(ctx)
			}
		}
	}
}

// enqueueAll queues every cached object.
func (rt *controllerRuntime) enqueueAll() {
	rt.queue.add(keyIssuers)
	rt.enqueueDependents()
	for _, key := range rt.bundles.keys() {
		rt.queue.add(keyBundle + key)
	}
}

// enqueueDependents queues everything whose issuer binding may have changed.
func (rt *controllerRuntime) enqueueDependents() {
	for _, pair := range []struct {
		prefix string
		inf    *informer
	}{{keyRequest, rt.requests}, {keyCertificate, rt.certificates}, {keyCSR, rt.csrs}} {
		for _, key := range pair.inf.keys() {
			rt.queue.add(pair.prefix + key)
		}
	}
}

func (rt *controllerRuntime) process(ctx context.Context, key string) {
	if key == keyIssuers {
		rt.processIssuers(ctx)
		return
	}
	rt.mu.Lock()
	ready := rt.issuersSynced
	clusterConfigs, issuerConfigs := rt.clusterConfigs, rt.issuerConfigs
	rt.mu.Unlock()
	if !ready {
		// Bindings are judged against issuers; wait for their first sync.
		rt.queue.addAfter(key, 200*time.Millisecond)
		return
	}
	switch {
	case strings.HasPrefix(key, keyBundle):
		name := strings.TrimPrefix(key, keyBundle)
		obj, ok := rt.bundles.get(name)
		if !ok {
			rt.forget(sectionBundles, key, name)
			return
		}
		_, posture, err := rt.c.syncTrustBundle(ctx, obj)
		rt.record(sectionBundles, key, name, posture, err)
	case strings.HasPrefix(key, keyCSR):
		name := strings.TrimPrefix(key, keyCSR)
		obj, ok := rt.csrs.get(name)
		if !ok {
			rt.forget(sectionCSR, key, name)
			return
		}
		_, posture, err := rt.c.syncKubernetesCSR(ctx, obj, issuerConfigs, clusterConfigs)
		rt.record(sectionCSR, key, name, posture, err)
	case strings.HasPrefix(key, keyRequest):
		name := strings.TrimPrefix(key, keyRequest)
		obj, ok := rt.requests.get(name)
		if !ok {
			rt.forget(sectionRequests, key, name)
			return
		}
		_, posture, err := rt.c.syncCertificateRequest(ctx, obj, issuerConfigs, clusterConfigs)
		if posture.Name == "" && err == nil {
			rt.forget(sectionRequests, key, name) // another issuer group's request
			return
		}
		rt.record(sectionRequests, key, name, posture, err)
		if posture.recheck > 0 {
			rt.queue.addAfter(key, posture.recheck)
		}
	case strings.HasPrefix(key, keyCertificate):
		name := strings.TrimPrefix(key, keyCertificate)
		obj, ok := rt.certificates.get(name)
		if !ok {
			rt.forget(sectionCertificates, key, name)
			return
		}
		now := time.Now()
		_, renewAt, posture, err := rt.c.syncNativeCertificate(ctx, obj, issuerConfigs, clusterConfigs, now)
		rt.record(sectionCertificates, key, name, posture, err)
		if err == nil && !renewAt.IsZero() {
			rt.queue.addAfter(key, renewAt.Sub(now))
		}
	}
}

// processIssuers re-judges every issuer and, when the usable set changed,
// re-queues everything bound to one.
func (rt *controllerRuntime) processIssuers(ctx context.Context) {
	for _, inf := range []*informer{rt.clusterIssuers, rt.issuers} {
		if synced, _, _ := inf.state(); !synced {
			rt.queue.addAfter(keyIssuers, 200*time.Millisecond)
			return
		}
	}
	clusterConfigs, err := rt.c.syncIssuerResources(ctx, rt.clusterIssuers.snapshot(), clusterIssuerCollectionPath(), "ClusterIssuer")
	if err != nil {
		rt.retry(keyIssuers, err)
		return
	}
	issuerConfigs, err := rt.c.syncIssuerResources(ctx, rt.issuers.snapshot(), issuerCollectionPath(""), "Issuer")
	if err != nil {
		rt.retry(keyIssuers, err)
		return
	}
	rt.queue.forget(keyIssuers)
	if _, refused := rt.c.token.state(); refused {
		// A repaired Secret is found by comparing it with the refused one, so objects
		// that wait try again at once instead of after their back-off.
		rt.queue.addAfter(keyIssuers, tokenPoll)
		if rt.c.token.credentialChanged(rt.c.signer) {
			rt.enqueueDependents()
		}
	}
	rt.mu.Lock()
	changed := !rt.issuersSynced || !maps.Equal(rt.clusterConfigs, clusterConfigs) || !maps.Equal(rt.issuerConfigs, issuerConfigs)
	rt.clusterConfigs, rt.issuerConfigs, rt.issuersSynced = clusterConfigs, issuerConfigs, true
	rt.mu.Unlock()
	if changed {
		rt.enqueueDependents()
	}
}

// record keeps an object's posture and decides whether to retry it.
func (rt *controllerRuntime) record(section, key, name string, posture PostureResource, err error) {
	rt.mu.Lock()
	rt.posture[section][name] = posture
	if err != nil {
		rt.failing[section][name] = true
	} else {
		delete(rt.failing[section], name)
	}
	rt.changed = true
	rt.mu.Unlock()
	if err != nil {
		rt.retry(key, err)
		return
	}
	rt.queue.forget(key)
}

func (rt *controllerRuntime) forget(section, key, name string) {
	rt.mu.Lock()
	if _, ok := rt.posture[section][name]; ok {
		rt.changed = true
	}
	delete(rt.posture[section], name)
	delete(rt.failing[section], name)
	rt.mu.Unlock()
	rt.queue.forget(key)
}

func (rt *controllerRuntime) retry(key string, err error) {
	var invalid permanentError
	if errors.As(err, &invalid) {
		rt.queue.forget(key)
		return
	}
	if errors.Is(err, ErrSecretAccessDenied) {
		rt.queue.forget(key)
		rt.queue.addAfter(key, accessRetry)
		return
	}
	rt.queue.retry(key)
}

func (rt *controllerRuntime) takeChanged() bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	changed := rt.changed
	rt.changed = false
	return changed
}

func (rt *controllerRuntime) report(ctx context.Context) {
	if rt.opts.Report == nil {
		return
	}
	report := rt.postureReport()
	if rt.opts.Report(ctx, report) == nil {
		rt.markDelivered(report)
	}
}

// markDelivered remembers which ready objects the control plane has now heard of.
func (rt *controllerRuntime) markDelivered(report ControllerPostureReport) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for name, section := range map[string]PostureSection{
		sectionCSR: report.CertificateSigning, sectionRequests: report.CertificateRequests,
		sectionCertificates: report.NativeCertificates, sectionBundles: report.TrustBundles,
	} {
		for _, resource := range section.Resources {
			if resource.State == "ready" {
				rt.delivered[name][deliveredKey(resource)] = struct{}{}
			}
		}
	}
}

// postureReport describes what the controller holds now. A section is
// complete only when its informer has listed and no object in it is failing;
// cert-manager's section is complete and empty when cert-manager is not
// installed, as there is then nothing of it to sign.
func (rt *controllerRuntime) postureReport() ControllerPostureReport {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	issuerFailure := false
	for _, issuer := range []*informer{rt.clusterIssuers, rt.issuers} {
		if issuer != nil {
			_, _, err := issuer.state()
			issuerFailure = issuerFailure || err != nil
		}
	}
	gather := func(name string, inf *informer) []PostureResource {
		byKey := make(map[string]PostureResource, len(rt.posture[name]))
		for key, resource := range rt.posture[name] {
			byKey[key] = resource
		}
		for _, obj := range inf.omittedSnapshot() {
			metadata, _ := obj["metadata"].(map[string]any)
			uid, _ := metadata["uid"].(string)
			byKey[objectKey(obj)] = PostureResource{
				Namespace: objectNamespace(obj), Name: objectName(obj), UID: uid,
				ResourceVersion: objectResourceVersion(obj), State: "failed", Reason: "api_response_too_large",
			}
		}
		resources := make([]PostureResource, 0, len(byKey))
		for _, resource := range byKey {
			resources = append(resources, resource)
		}
		sortPosture(resources)
		if name == sectionRequests {
			resources = currentRequests(resources)
		}
		forgetDelivered(rt.delivered[name], resources)
		return resources
	}
	held := map[string][]PostureResource{
		sectionCSR: gather(sectionCSR, rt.csrs), sectionRequests: gather(sectionRequests, rt.requests),
		sectionCertificates: gather(sectionCertificates, rt.certificates), sectionBundles: gather(sectionBundles, rt.bundles),
	}
	budgets := postureBudgets(held)
	section := func(name string, inf *informer, optional bool) PostureSection {
		resources, total := limitSection(held[name], rt.delivered[name], budgets[name])
		synced, installed, lastErr := inf.state()
		result := PostureSection{Complete: true, Resources: resources}
		switch {
		case optional && errors.Is(lastErr, errNotInstalled):
		case lastErr != nil || (!rt.issuersSynced && issuerFailure):
			result = PostureSection{FailureCode: "reconcile_failed", Resources: resources}
		case !synced || !rt.issuersSynced:
			result = PostureSection{FailureCode: "not_reconciled", Resources: resources}
		case (!installed && !optional) || len(rt.failing[name]) > 0:
			result = PostureSection{FailureCode: "reconcile_failed", Resources: resources}
		case total > len(resources):
			result = PostureSection{FailureCode: FailureTooMany, Resources: resources, Total: total}
		}
		return result
	}
	seconds := int(rt.opts.ReportEvery / time.Second)
	seconds = max(1, min(seconds, 86400))
	return ControllerPostureReport{
		ReportID: uuid.NewString(), ClusterID: rt.opts.ClusterID, ReconcileIntervalSeconds: seconds,
		CertificateSigning:  section(sectionCSR, rt.csrs, false),
		CertificateRequests: section(sectionRequests, rt.requests, true),
		NativeCertificates:  section(sectionCertificates, rt.certificates, true),
		TrustBundles:        section(sectionBundles, rt.bundles, false),
	}
}
