// SPDX-License-Identifier: BUSL-1.1

package k8s

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/mtls"
)

const (
	runSignerURL      = "https://trstctl.test/api/v1/ca/authorities/a1/issue"
	resClusterIssuers = "trstctl.com/v1alpha1/clusterissuers"
	resIssuers        = "trstctl.com/v1alpha1/issuers"
	resCertificates   = "trstctl.com/v1alpha1/certificates"
	resTrustBundles   = "trstctl.com/v1alpha1/trustbundles"
	resCSRs           = "certificates.k8s.io/v1/certificatesigningrequests"
	resConfigMaps     = "v1/configmaps"
	resSecrets        = "v1/secrets"
)

// runFixture runs the event-driven controller against a fake API server that
// serves no cert-manager resources, with resync and heartbeat an hour away so
// only watch events can drive it.
type runFixture struct {
	api     *fakeAPI
	ca      *mtls.CA
	mu      sync.Mutex
	reports []ControllerPostureReport
	// lifetime, when set, replaces the lifetime that the controller asks for, so that a
	// test can see renewals without waiting for the shortest lifetime an issuer allows.
	lifetime atomic.Int64
}

func startRunFixture(t *testing.T) *runFixture {
	t.Helper()
	ca, err := mtls.NewCA("run fixture CA")
	if err != nil {
		t.Fatal(err)
	}
	// The fixture's CA stands in for the control plane's signer, which builds
	// its weak-key tables at startup (internal/server/run.go and
	// internal/signing/serve.go). Sign one throwaway request on the curve these
	// tests use before anything is timed, so the first CSR a test waits for is
	// not the one that builds the table: under CI's race detector and
	// module-wide coverage that one-time setup took most of a 5 s wait.
	warm, err := mtls.GenerateAgentKey("warm.apps.svc")
	if err != nil {
		t.Fatal(err)
	}
	warmCSR, err := warm.CSR()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ca.SignClientCSR(warmCSR, time.Minute); err != nil {
		t.Fatal(err)
	}
	f := &runFixture{
		api: newFakeAPI(resClusterIssuers, resIssuers, resCertificates, resTrustBundles, resCSRs, resConfigMaps, resSecrets),
		ca:  ca,
	}
	f.api.configMapReadNamespaces = map[string]bool{"apps": true, "payments": true, "billing": true}
	srv := httptest.NewServer(f.api.handler())
	controller, err := NewIssuerController(New(srv.URL, "tok", "apps", srv.Client()), SignerFunc(func(_ context.Context, csrDER []byte, ttl time.Duration) ([]byte, error) {
		if lifetime := time.Duration(f.lifetime.Load()); lifetime > 0 {
			ttl = lifetime
		}
		return ca.SignClientCSR(csrDER, ttl)
	}), DefaultIssuerGroup, runSignerURL, fixtureTrustPolicy(t, true, "apps,payments,billing"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- controller.Run(ctx, RunOptions{
			ClusterID: "sha256:" + strings.Repeat("a", 64), ReportEvery: time.Hour, Resync: time.Hour,
			Report: func(_ context.Context, report ControllerPostureReport) error {
				f.mu.Lock()
				defer f.mu.Unlock()
				f.reports = append(f.reports, report)
				return nil
			},
		})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
		srv.Close()
	})
	return f
}

func (f *runFixture) lastReport() (ControllerPostureReport, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reports) == 0 {
		return ControllerPostureReport{}, false
	}
	return f.reports[len(f.reports)-1], true
}

func runTrustBundle(name, bundlePEM string, namespaces ...string) map[string]any {
	targets := make([]any, 0, len(namespaces))
	for _, namespace := range namespaces {
		targets = append(targets, namespace)
	}
	return map[string]any{
		"apiVersion": trstctlAPIVersion, "kind": "TrustBundle", "metadata": map[string]any{"name": name},
		"spec": map[string]any{"caBundlePEM": bundlePEM, "target": map[string]any{"configMapName": name + "-ca", "namespaces": targets}},
	}
}

func configMapBundle(f *runFixture, namespace, name string) string {
	obj, ok := f.api.get(resConfigMaps, namespace, name)
	if !ok {
		return ""
	}
	data, _ := obj["data"].(map[string]any)
	value, _ := data["ca-bundle.pem"].(string)
	return value
}

// quiet waits until the controller has made no API write for a second.
func quiet(t *testing.T, f *runFixture) int {
	t.Helper()
	last := f.api.totalWrites()
	stableSince := time.Now()
	deadline := time.Now().Add(10 * time.Second)
	for time.Since(stableSince) < time.Second {
		if time.Now().After(deadline) {
			t.Fatalf("the controller kept writing: %v", f.api.writes)
		}
		time.Sleep(50 * time.Millisecond)
		if now := f.api.totalWrites(); now != last {
			last, stableSince = now, time.Now()
		}
	}
	return last
}

// A137: TrustBundles are distributed from watch events (resync is an hour
// away), a converged bundle causes no further writes, a deleted or edited
// ConfigMap is put back, a new target namespace is filled, and the posture
// report that follows is complete — with cert-manager not installed.
func TestRunDistributesTrustBundlesFromWatchEvents(t *testing.T) {
	f := startRunFixture(t)
	bundle := string(f.ca.BundlePEM())
	time.Sleep(200 * time.Millisecond) // let the informers list an empty cluster first
	f.api.seed(resTrustBundles, runTrustBundle("roots", bundle, "apps", "payments"))
	eventually(t, "the bundle reaches both namespaces", func() bool {
		return configMapBundle(f, "apps", "roots-ca") == bundle && configMapBundle(f, "payments", "roots-ca") == bundle
	})
	eventually(t, "the bundle is marked Ready", func() bool {
		obj, _ := f.api.get(resTrustBundles, "", "roots")
		return isReady(obj)
	})
	writes := quiet(t, f)
	time.Sleep(time.Second)
	if now := f.api.totalWrites(); now != writes {
		t.Fatalf("a converged bundle kept writing: %d writes became %d (%v)", writes, now, f.api.writes)
	}

	f.api.remove(resConfigMaps, "payments", "roots-ca")
	eventually(t, "a deleted ConfigMap is restored", func() bool { return configMapBundle(f, "payments", "roots-ca") == bundle })
	f.api.mutate(resConfigMaps, "apps", "roots-ca", func(obj map[string]any) {
		obj["data"] = map[string]any{"ca-bundle.pem": "tampered", "other.pem": "kept"}
	})
	eventually(t, "an edited ConfigMap is restored", func() bool { return configMapBundle(f, "apps", "roots-ca") == bundle })
	f.api.mu.Lock()
	rejectedReads := f.api.rejectedConfigMapReads
	f.api.mu.Unlock()
	if rejectedReads != 0 {
		t.Fatalf("controller read ConfigMaps outside admitted namespaces %d times", rejectedReads)
	}
	if obj, _ := f.api.get(resConfigMaps, "apps", "roots-ca"); obj["data"].(map[string]any)["other.pem"] != "kept" {
		t.Fatal("restoring the bundle dropped another key in the ConfigMap")
	}

	f.api.mutate(resTrustBundles, "", "roots", func(obj map[string]any) {
		obj["spec"].(map[string]any)["target"].(map[string]any)["namespaces"] = []any{"apps", "payments", "billing"}
	})
	eventually(t, "a new target namespace is filled and counted", func() bool {
		obj, _ := f.api.get(resTrustBundles, "", "roots")
		status, _ := obj["status"].(map[string]any)
		return configMapBundle(f, "billing", "roots-ca") == bundle && status["targets"] == float64(3)
	})
	eventually(t, "a complete posture report follows", func() bool {
		report, ok := f.lastReport()
		return ok && report.TrustBundles.Complete && len(report.TrustBundles.Resources) == 1 &&
			report.TrustBundles.Resources[0].State == "ready" && len(report.TrustBundles.Resources[0].PublicHash) == 64 &&
			report.CertificateRequests.Complete && report.CertificateSigning.Complete
	})
}

// A137: an invalid bundle is reported failed and not retried on a timer; it
// is reconsidered when it changes. Nothing is distributed, and the bundle
// itself says why: Ready=False with reason DistributionFailed (A139).
func TestRunReportsAnInvalidTrustBundleWithoutRetrying(t *testing.T) {
	f := startRunFixture(t)
	f.api.seed(resTrustBundles, runTrustBundle("bad", "-----BEGIN PRIVATE KEY-----\nS0VZ\n-----END PRIVATE KEY-----\n", "apps"))
	eventually(t, "the invalid bundle is reported failed", func() bool {
		report, ok := f.lastReport()
		return ok && !report.TrustBundles.Complete && report.TrustBundles.FailureCode == "reconcile_failed" &&
			len(report.TrustBundles.Resources) == 1 && report.TrustBundles.Resources[0].State == "failed"
	})
	if f.api.writeCount(http.MethodPost, resConfigMaps) != 0 {
		t.Fatalf("an invalid bundle was distributed: %v", f.api.writes)
	}
	eventually(t, "the invalid bundle reads Ready=False with the reason", func() bool {
		obj, _ := f.api.get(resTrustBundles, "", "bad")
		return trustBundleReadyReason(obj) == "False/DistributionFailed"
	})
	if writes := f.api.writeCount(http.MethodPut, resTrustBundles); writes > 1 {
		t.Fatalf("an invalid bundle's status was rewritten %d times without a change", writes)
	}
	f.api.mutate(resTrustBundles, "", "bad", func(obj map[string]any) {
		obj["spec"].(map[string]any)["caBundlePEM"] = string(f.ca.BundlePEM())
	})
	eventually(t, "the corrected bundle is distributed", func() bool { return configMapBundle(f, "apps", "bad-ca") != "" })
}

// trustBundleReadyReason is a TrustBundle's Ready condition as "status/reason".
func trustBundleReadyReason(obj map[string]any) string {
	status, _ := obj["status"].(map[string]any)
	conditions, _ := status["conditions"].([]any)
	for _, raw := range conditions {
		condition, _ := raw.(map[string]any)
		if condition["type"] == "Ready" {
			s, _ := condition["status"].(string)
			reason, _ := condition["reason"].(string)
			return s + "/" + reason
		}
	}
	return ""
}

// A144: an approved native CSR is signed from its watch event, including one
// approved after it was created, with cert-manager absent.
func TestRunSignsApprovedCSRsAsTheyAreApproved(t *testing.T) {
	f := startRunFixture(t)
	f.api.seed(resClusterIssuers, map[string]any{
		"metadata": map[string]any{"name": "platform"}, "spec": map[string]any{"signerURL": runSignerURL},
	})
	request := func(name string, approved bool) map[string]any {
		key, err := mtls.GenerateAgentKey(name + ".apps.svc")
		if err != nil {
			t.Fatal(err)
		}
		der, err := key.CSR()
		if err != nil {
			t.Fatal(err)
		}
		obj := map[string]any{
			"metadata": map[string]any{"name": name},
			"spec": map[string]any{
				"request":    base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})),
				"signerName": "trstctl.com/platform",
			},
		}
		if approved {
			obj["status"] = map[string]any{"conditions": []any{map[string]any{"type": "Approved", "status": "True"}}}
		}
		return obj
	}
	signed := func(name string) bool {
		obj, _ := f.api.get(resCSRs, "", name)
		status, _ := obj["status"].(map[string]any)
		cert, _ := status["certificate"].(string)
		return cert != ""
	}
	f.api.seed(resCSRs, request("approved", true))
	f.api.seed(resCSRs, request("later", false))
	eventually(t, "the approved CSR is signed", func() bool { return signed("approved") })
	time.Sleep(300 * time.Millisecond)
	if signed("later") {
		t.Fatal("an unapproved CSR was signed")
	}
	f.api.mutate(resCSRs, "", "later", func(obj map[string]any) {
		obj["status"] = map[string]any{"conditions": []any{map[string]any{"type": "Approved", "status": "True"}}}
	})
	eventually(t, "a CSR approved later is signed", func() bool { return signed("later") })
}

// A144: a native trstctl Certificate is issued into its Secret, renewed two
// thirds of the way through its validity without waiting for a resync, and
// reissued when its Secret is deleted or its spec changes.
func TestRunIssuesAndRenewsNativeCertificates(t *testing.T) {
	f := startRunFixture(t)
	f.lifetime.Store(int64(3 * time.Second))
	f.api.seed(resClusterIssuers, map[string]any{
		"metadata": map[string]any{"name": "short"}, "spec": map[string]any{"signerURL": runSignerURL},
	})
	f.api.seed(resCertificates, map[string]any{
		"metadata": map[string]any{"name": "web", "namespace": "apps"},
		"spec": map[string]any{
			"secretName": "web-tls", "dnsNames": []any{"web.apps.svc"},
			"issuerRef": map[string]any{"name": "short", "kind": "ClusterIssuer", "group": DefaultIssuerGroup},
		},
	})
	certificate := func() string {
		obj, _ := f.api.get(resSecrets, "apps", "web-tls")
		data, _ := obj["data"].(map[string]any)
		value, _ := data["tls.crt"].(string)
		return value
	}
	eventually(t, "the certificate is issued into its Secret", func() bool { return certificate() != "" })
	first := certificate()
	// The Secret is written before the status that records it.
	eventually(t, "the issuance is recorded in status", func() bool {
		obj, _ := f.api.get(resCertificates, "apps", "web")
		status, _ := obj["status"].(map[string]any)
		return stringField(status, "renewalTime") != ""
	})
	obj, _ := f.api.get(resCertificates, "apps", "web")
	status, _ := obj["status"].(map[string]any)
	renewAt, err := time.Parse(time.RFC3339, stringField(status, "renewalTime"))
	if err != nil || !isReady(obj) || stringField(status, "specHash") == "" || stringField(status, "notAfter") == "" {
		t.Fatalf("issued status = %v (%v)", status, err)
	}
	// The control plane is told which certificate the Secret holds.
	eventually(t, "the certificate is reported with its fingerprint", func() bool {
		report, ok := f.lastReport()
		return ok && report.NativeCertificates.Complete && len(report.NativeCertificates.Resources) == 1 &&
			report.NativeCertificates.Resources[0].Namespace == "apps" && report.NativeCertificates.Resources[0].State == "ready" &&
			len(report.NativeCertificates.Resources[0].PublicHash) == 64
	})
	if until := time.Until(renewAt); until > 3*time.Second {
		t.Fatalf("renewal is %s away for a three-second certificate", until)
	}
	eventually(t, "the certificate is renewed before it expires", func() bool { return certificate() != "" && certificate() != first })

	f.api.remove(resSecrets, "apps", "web-tls")
	f.api.mutate(resCertificates, "apps", "web", func(obj map[string]any) {
		obj["spec"].(map[string]any)["dnsNames"] = []any{"web.apps.svc", "www.apps.svc"}
	})
	eventually(t, "a changed spec is reissued into a recreated Secret", func() bool {
		obj, _ := f.api.get(resCertificates, "apps", "web")
		status, _ := obj["status"].(map[string]any)
		spec, _ := obj["spec"].(map[string]any)
		return certificate() != "" && stringField(status, "specHash") == nativeSpecHash(spec)
	})
}

// The full Reconcile pass no longer stops at a cluster without cert-manager:
// it still signs native CSRs and distributes trust bundles, and its second
// pass over the converged bundle writes nothing.
func TestReconcileWithoutCertManagerSignsCSRsAndDistributesBundles(t *testing.T) {
	ca, err := mtls.NewCA("full pass CA")
	if err != nil {
		t.Fatal(err)
	}
	api := newFakeAPI(resClusterIssuers, resIssuers, resCertificates, resTrustBundles, resCSRs, resConfigMaps, resSecrets)
	srv := httptest.NewServer(api.handler())
	defer srv.Close()
	controller, err := NewIssuerController(New(srv.URL, "tok", "apps", srv.Client()), SignerFunc(func(_ context.Context, csrDER []byte, ttl time.Duration) ([]byte, error) {
		return ca.SignClientCSR(csrDER, ttl)
	}), DefaultIssuerGroup, runSignerURL, fixtureTrustPolicy(t, false, "apps"))
	if err != nil {
		t.Fatal(err)
	}
	api.seed(resClusterIssuers, map[string]any{"metadata": map[string]any{"name": "platform"}, "spec": map[string]any{"signerURL": runSignerURL}})
	key, err := mtls.GenerateAgentKey("db.apps.svc")
	if err != nil {
		t.Fatal(err)
	}
	der, err := key.CSR()
	if err != nil {
		t.Fatal(err)
	}
	api.seed(resCSRs, map[string]any{
		"metadata": map[string]any{"name": "db"},
		"spec": map[string]any{
			"request":    base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})),
			"signerName": "trstctl.com/platform",
		},
		"status": map[string]any{"conditions": []any{map[string]any{"type": "Approved", "status": "True"}}},
	})
	api.seed(resTrustBundles, runTrustBundle("roots", string(ca.BundlePEM()), "apps"))

	result, err := controller.Reconcile(context.Background(), "apps")
	if err != nil {
		t.Fatalf("Reconcile without cert-manager: %v", err)
	}
	if !result.CertificateRequestComplete || result.KubernetesCSRsSigned != 1 || result.TrustBundlesDistributed != 1 || !result.TrustBundleComplete {
		t.Fatalf("result = %+v, want the CSR signed and the bundle distributed", result)
	}
	before := api.totalWrites()
	again, err := controller.Reconcile(context.Background(), "apps")
	if err != nil || again.TrustBundlesDistributed != 0 || again.KubernetesCSRsSigned != 0 {
		t.Fatalf("second pass = %+v, %v", again, err)
	}
	if after := api.totalWrites(); after != before {
		t.Fatalf("a second pass over converged objects wrote %d times: %v", after-before, api.writes)
	}
	if posture := again.TrustBundlePosture; len(posture) != 1 || posture[0].State != "ready" || posture[0].Reason != "already_ready" {
		t.Fatalf("converged bundle posture = %+v", posture)
	}
}

// A138: a TrustBundle the control plane rolls out here is created as the
// agent's own object (and then distributed by the watch-driven controller), a
// repeat changes nothing, a changed bundle updates it, someone else's object of
// the same name is left alone, and a bundle that does not match its hash is
// refused.
func TestApplyDesiredTrustBundlesCreatesUpdatesAndRefuses(t *testing.T) {
	f := startRunFixture(t)
	srv := httptest.NewServer(f.api.handler())
	defer srv.Close()
	controller, err := NewIssuerController(New(srv.URL, "tok", "apps", srv.Client()), SignerFunc(func(context.Context, []byte, time.Duration) ([]byte, error) {
		return nil, nil
	}), DefaultIssuerGroup, runSignerURL, fixtureTrustPolicy(t, true, "apps,payments"))
	if err != nil {
		t.Fatal(err)
	}
	bundle, hash, err := trustBundlePEM(map[string]any{"caBundlePEM": string(f.ca.BundlePEM())})
	if err != nil {
		t.Fatal(err)
	}
	desired := DesiredTrustBundle{
		RolloutID: "11111111-1111-4111-8111-111111111111", Name: "platform-roots", CABundlePEM: bundle, BundleSHA256: hash,
		ConfigMapName: "platform-roots", Key: "ca-bundle.pem", Namespaces: []string{"apps"},
	}
	ctx := context.Background()
	if n, err := controller.ApplyDesiredTrustBundles(ctx, []DesiredTrustBundle{desired}); err != nil || n != 1 {
		t.Fatalf("first apply = %d, %v", n, err)
	}
	obj, ok := f.api.get(resTrustBundles, "", "platform-roots")
	if !ok || fakeMeta(obj)["labels"].(map[string]any)["app.kubernetes.io/managed-by"] != "trstctl-agent" ||
		fakeMeta(obj)["annotations"].(map[string]any)[trustRolloutAnnotation] != desired.RolloutID {
		t.Fatalf("applied TrustBundle = %v", obj)
	}
	eventually(t, "the running controller distributes the rolled-out bundle", func() bool {
		return configMapBundle(f, "apps", "platform-roots") == bundle
	})
	if n, err := controller.ApplyDesiredTrustBundles(ctx, []DesiredTrustBundle{desired}); err != nil || n != 0 {
		t.Fatalf("repeat apply = %d, %v", n, err)
	}
	moved := desired
	moved.RolloutID, moved.Namespaces = "22222222-2222-4222-8222-222222222222", []string{"apps", "payments"}
	if n, err := controller.ApplyDesiredTrustBundles(ctx, []DesiredTrustBundle{moved}); err != nil || n != 1 {
		t.Fatalf("changed apply = %d, %v", n, err)
	}
	eventually(t, "the new namespace receives the bundle", func() bool { return configMapBundle(f, "payments", "platform-roots") == bundle })

	f.api.seed(resTrustBundles, map[string]any{"metadata": map[string]any{"name": "someone-elses"}, "spec": map[string]any{"caBundlePEM": bundle}})
	foreign := desired
	foreign.Name = "someone-elses"
	if _, err := controller.ApplyDesiredTrustBundles(ctx, []DesiredTrustBundle{foreign}); err == nil || !strings.Contains(err.Error(), "not created by the agent") {
		t.Fatalf("apply over a foreign TrustBundle = %v", err)
	}
	mismatched := desired
	mismatched.Name, mismatched.BundleSHA256 = "mismatched", strings.Repeat("0", 64)
	if _, err := controller.ApplyDesiredTrustBundles(ctx, []DesiredTrustBundle{mismatched}); err == nil {
		t.Fatal("a bundle that does not match its hash was applied")
	}
	if _, exists := f.api.get(resTrustBundles, "", "mismatched"); exists {
		t.Fatal("a mismatched bundle was written")
	}
}

// A139: a TrustBundle with Secret and ClusterTrustBundle targets is also
// written into an Opaque Secret in each target namespace and published as a
// ClusterTrustBundle, all labeled as the agent's own; a second pass writes
// nothing; someone else's Secret of the same name is refused; and a cluster that
// does not serve ClusterTrustBundle is told how to enable it.
func TestTrustBundleSecretAndClusterTrustBundleTargets(t *testing.T) {
	const resCTB = "certificates.k8s.io/v1beta1/clustertrustbundles"
	ca, err := mtls.NewCA("trust targets CA")
	if err != nil {
		t.Fatal(err)
	}
	api := newFakeAPI(resClusterIssuers, resIssuers, resCertificates, resTrustBundles, resCSRs, resConfigMaps, resSecrets, resCTB)
	srv := httptest.NewServer(api.handler())
	defer srv.Close()
	controller, err := NewIssuerController(New(srv.URL, "tok", "apps", srv.Client()), SignerFunc(func(context.Context, []byte, time.Duration) ([]byte, error) {
		return nil, nil
	}), DefaultIssuerGroup, runSignerURL, fixtureTrustPolicy(t, false, "apps,payments"))
	if err != nil {
		t.Fatal(err)
	}
	bundle := runTrustBundle("roots", string(ca.BundlePEM()), "apps", "payments")
	target := bundle["spec"].(map[string]any)["target"].(map[string]any)
	target["secret"] = map[string]any{"name": "roots-ca"}
	target["clusterTrustBundle"] = map[string]any{"name": "roots"}
	api.seed(resTrustBundles, bundle)
	ctx := context.Background()

	result, err := controller.Reconcile(ctx, "apps")
	if err != nil || !result.TrustBundleComplete {
		t.Fatalf("reconcile = %+v, %v", result, err)
	}
	normalized := strings.TrimSpace(string(ca.BundlePEM())) + "\n"
	for _, namespace := range []string{"apps", "payments"} {
		obj, ok := api.get(resSecrets, namespace, "roots-ca")
		if !ok || obj["type"] != "Opaque" || !trustObjectOwned(fakeMeta(obj), "roots") {
			t.Fatalf("Secret %s/roots-ca = %v", namespace, obj)
		}
		encoded, _ := obj["data"].(map[string]any)["ca.crt"].(string)
		if decoded, err := base64.StdEncoding.DecodeString(encoded); err != nil || string(decoded) != normalized {
			t.Fatalf("Secret %s/roots-ca ca.crt = %q (%v)", namespace, decoded, err)
		}
	}
	ctb, ok := api.get(resCTB, "", "roots")
	if !ok || ctb["spec"].(map[string]any)["trustBundle"] != normalized || !trustObjectOwned(fakeMeta(ctb), "roots") {
		t.Fatalf("ClusterTrustBundle = %v", ctb)
	}
	status, _ := func() (map[string]any, bool) {
		obj, ok := api.get(resTrustBundles, "", "roots")
		status, _ := obj["status"].(map[string]any)
		return status, ok
	}()
	if status["secretTargets"] != float64(2) || status["clusterTrustBundle"] != "roots" || status["targets"] != float64(2) {
		t.Fatalf("status = %v", status)
	}
	before := api.totalWrites()
	if _, err := controller.Reconcile(ctx, "apps"); err != nil {
		t.Fatal(err)
	}
	if after := api.totalWrites(); after != before {
		t.Fatalf("a converged bundle with Secret and ClusterTrustBundle targets wrote %d times: %v", after-before, api.writes)
	}

	api.seed(resSecrets, map[string]any{"metadata": map[string]any{"name": "taken", "namespace": "apps"}, "data": map[string]any{"ca.crt": "b3RoZXI="}})
	taken := runTrustBundle("taken-roots", string(ca.BundlePEM()), "apps")
	taken["spec"].(map[string]any)["target"].(map[string]any)["secret"] = map[string]any{"name": "taken"}
	api.seed(resTrustBundles, taken)
	if _, err := controller.Reconcile(ctx, "apps"); err == nil || !strings.Contains(err.Error(), "was not created for TrustBundle taken-roots") {
		t.Fatalf("reconcile over someone else's Secret = %v", err)
	}
	if obj, _ := api.get(resSecrets, "apps", "taken"); obj["data"].(map[string]any)["ca.crt"] != "b3RoZXI=" {
		t.Fatal("someone else's Secret was changed")
	}
	// The refused bundle says why on its own status, and saying so once is
	// enough: the same failure again writes nothing.
	notReady := func(api *fakeAPI, name, want string) {
		t.Helper()
		obj, _ := api.get(resTrustBundles, "", name)
		conditions, _ := obj["status"].(map[string]any)["conditions"].([]any)
		if len(conditions) != 1 {
			t.Fatalf("%s conditions = %v", name, conditions)
		}
		ready, _ := conditions[0].(map[string]any)
		if ready["status"] != "False" || ready["reason"] != "DistributionFailed" || !strings.Contains(ready["message"].(string), want) {
			t.Fatalf("%s Ready = %v", name, ready)
		}
	}
	notReady(api, "taken-roots", "was not created for TrustBundle taken-roots")
	before = api.totalWrites()
	if _, err := controller.Reconcile(ctx, "apps"); err == nil {
		t.Fatal("the refused bundle reconciled")
	}
	if after := api.totalWrites(); after != before {
		t.Fatalf("an unchanged failure wrote %d times: %v", after-before, api.writes)
	}
	api.remove(resSecrets, "apps", "taken")
	if result, err := controller.Reconcile(ctx, "apps"); err != nil || !result.TrustBundleComplete {
		t.Fatalf("reconcile after the foreign Secret was removed = %+v, %v", result, err)
	}
	if obj, _ := api.get(resTrustBundles, "", "taken-roots"); !isReady(obj) {
		t.Fatalf("taken-roots after the foreign Secret was removed = %v", obj["status"])
	}

	plain := newFakeAPI(resClusterIssuers, resIssuers, resCertificates, resTrustBundles, resCSRs, resConfigMaps, resSecrets)
	plainSrv := httptest.NewServer(plain.handler())
	defer plainSrv.Close()
	plainController, err := NewIssuerController(New(plainSrv.URL, "tok", "apps", plainSrv.Client()), SignerFunc(func(context.Context, []byte, time.Duration) ([]byte, error) {
		return nil, nil
	}), DefaultIssuerGroup, runSignerURL, fixtureTrustPolicy(t, false, "apps,payments"))
	if err != nil {
		t.Fatal(err)
	}
	projected := runTrustBundle("projected", string(ca.BundlePEM()), "apps")
	projected["spec"].(map[string]any)["target"].(map[string]any)["clusterTrustBundle"] = map[string]any{"name": "projected"}
	plain.seed(resTrustBundles, projected)
	if _, err := plainController.Reconcile(ctx, "apps"); err == nil || !strings.Contains(err.Error(), "does not serve the ClusterTrustBundle API") {
		t.Fatalf("ClusterTrustBundle target on a cluster without the API = %v", err)
	}
	notReady(plain, "projected", "enable certificates.k8s.io/v1beta1 clustertrustbundles")
}

// An update that loses the optimistic-concurrency race with the controller's
// own status write (409 Conflict) is read again and reapplied, instead of
// failing the rollout: the conflict says only that the object moved.
func TestApplyDesiredTrustBundleRetriesAnUpdateConflict(t *testing.T) {
	f := startRunFixture(t)
	inner := f.api.handler()
	var puts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Advance the live resourceVersion between the rollout's read and PUT.
		// The API itself rejects the stale version. A retry must reread the
		// operator's annotation and preserve it when updating the rollout.
		if r.Method == http.MethodPut && r.URL.Path == trustBundleCollectionPath()+"/platform-roots" && puts.Add(1) == 1 {
			f.api.mutate(resTrustBundles, "", "platform-roots", func(obj map[string]any) {
				fakeMeta(obj)["annotations"].(map[string]any)["example.org/review"] = "approved"
			})
		}
		inner.ServeHTTP(w, r)
	}))
	defer srv.Close()
	controller, err := NewIssuerController(New(srv.URL, "tok", "apps", srv.Client()), SignerFunc(func(context.Context, []byte, time.Duration) ([]byte, error) {
		return nil, nil
	}), DefaultIssuerGroup, runSignerURL, fixtureTrustPolicy(t, true, "apps"))
	if err != nil {
		t.Fatal(err)
	}
	bundle, hash, err := trustBundlePEM(map[string]any{"caBundlePEM": string(f.ca.BundlePEM())})
	if err != nil {
		t.Fatal(err)
	}
	desired := DesiredTrustBundle{
		RolloutID: "11111111-1111-4111-8111-111111111111", Name: "platform-roots", CABundlePEM: bundle, BundleSHA256: hash,
		ConfigMapName: "platform-roots", Key: "ca-bundle.pem", Namespaces: []string{"apps"},
	}
	ctx := context.Background()
	if n, err := controller.ApplyDesiredTrustBundles(ctx, []DesiredTrustBundle{desired}); err != nil || n != 1 {
		t.Fatalf("first apply = %d, %v", n, err)
	}
	// The watch worker also updates this object's resourceVersion when it
	// records the initial deployment. Observe that commit before introducing
	// the single competing write whose exact retry count this test checks.
	eventually(t, "the initial rollout is deployed and Ready", func() bool {
		obj, ok := f.api.get(resTrustBundles, "", "platform-roots")
		return ok && isReady(obj) && configMapBundle(f, "apps", "platform-roots") == bundle
	})
	moved := desired
	moved.RolloutID = "22222222-2222-4222-8222-222222222222"
	if n, err := controller.ApplyDesiredTrustBundles(ctx, []DesiredTrustBundle{moved}); err != nil || n != 1 {
		t.Fatalf("apply after a conflicting update = %d, %v", n, err)
	}
	// The refused update and its retry. The running controller answers the operator's edit
	// with a status write of its own, which can refuse one more.
	if got := puts.Load(); got < 2 || got > trustBundleUpdateAttempts {
		t.Fatalf("updates sent = %d, want the refused one and its retry", got)
	}
	obj, ok := f.api.get(resTrustBundles, "", "platform-roots")
	if !ok {
		t.Fatal("TrustBundle gone")
	}
	meta, _ := obj["metadata"].(map[string]any)
	annotations, _ := meta["annotations"].(map[string]any)
	if annotations[trustRolloutAnnotation] != moved.RolloutID || annotations["example.org/review"] != "approved" {
		t.Fatalf("TrustBundle annotations = %v", annotations)
	}
}
