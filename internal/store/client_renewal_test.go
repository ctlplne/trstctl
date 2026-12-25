// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

const (
	renewalLife = 72 * time.Hour
	// A healthy client asks again two thirds into the life of its certificate.
	renewalStep = 48 * time.Hour
	alertWindow = 14 * 24 * time.Hour
)

// renewalFleet records certificates of clients the way the projection does, and says which
// of them the store names.
type renewalFleet struct {
	t     *testing.T
	st    *store.Store
	n     int
	seq   uint64            // the sequence of the last report of the cluster
	ids   map[string]string // label to certificate id
	clock time.Time         // the time of the next recording event
}

func newRenewalFleet(t *testing.T) *renewalFleet {
	return &renewalFleet{t: t, st: newStore(t), ids: map[string]string{}, clock: time.Now().UTC().Truncate(time.Microsecond).Add(-24 * time.Hour)}
}

type renewalCert struct {
	tenant, label, name, source, key string
	protocol                         string // the recorded enrollment protocol, if any
	san                              string // the only alternative name, if it is not name
	nameless                         bool   // no alternative name at all
	start                            time.Time
	life                             time.Duration
	provenance                       string // the Kubernetes Certificate object that asked for it
}

const renewalCluster = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func (f *renewalFleet) add(c renewalCert) string {
	f.t.Helper()
	f.n++
	f.clock = f.clock.Add(time.Second)
	if c.tenant == "" {
		c.tenant = tenantA
	}
	if c.source == "" {
		c.source = "protocol:est"
	}
	if c.life == 0 {
		c.life = renewalLife
	}
	id := fmt.Sprintf("0c0c0c0c-0000-4000-8000-%012d", f.n)
	fingerprint := fmt.Sprintf("%064x", f.n)
	f.ids[c.label] = id
	ctx := f.t.Context()
	notAfter := c.start.Add(c.life)
	sans := []string{c.name}
	if c.san != "" {
		sans = []string{c.san}
	}
	if c.nameless {
		sans = nil
	}
	if err := f.st.WithTenant(ctx, c.tenant, func(tx pgx.Tx) error {
		return f.st.ApplyCertificateRecordedTx(ctx, tx, store.Certificate{
			ID: id, TenantID: c.tenant, Subject: c.name, SANs: sans, Fingerprint: fingerprint, Serial: fmt.Sprint(f.n), EnrollmentProtocol: c.protocol,
			Source: c.source, IssuanceIdempotencyKey: c.key, NotBefore: &c.start, NotAfter: &notAfter, CreatedAt: f.clock,
		})
	}); err != nil {
		f.t.Fatal(err)
	}
	if c.provenance != "" {
		f.reportFromCluster(c.tenant, fingerprint, c.label, c.provenance)
	}
	return id
}

// reportFromCluster projects that the cluster holds the certificate for one of its objects.
func (f *renewalFleet) reportFromCluster(tenant, fingerprint, request, object string) {
	f.t.Helper()
	f.seq++
	if err := f.st.WithTenant(f.t.Context(), tenant, func(tx pgx.Tx) error {
		return f.st.ApplyKubernetesCertificateProvenanceTx(f.t.Context(), tx, store.KubernetesCertificateProvenance{
			TenantID: tenant, ClusterID: renewalCluster, Namespace: "default", RequestName: "request-" + request,
			RequestUID: "uid-" + request, CertificateName: object, CertificateUID: object, Fingerprint: fingerprint,
			ControllerID: "0c0c0c0c-0000-4000-8000-00000000c001", ReportID: "0c0c0c0c-0000-4000-8000-00000000c002", ObservedAt: f.clock, EventSequence: f.seq,
		})
	}); err != nil {
		f.t.Fatal(err)
	}
}

// reconcile projects a report of the cluster's certificate requests: the requests, in state
// failed, of the named Certificate objects. The certificates that a report delivers are
// projected with reportFromCluster.
func (f *renewalFleet) reconcile(at time.Time, complete bool, objects ...string) {
	f.t.Helper()
	f.seq++
	failure := ""
	if !complete {
		failure = "not_reconciled"
	}
	resources := []store.KubernetesPostureResource{}
	for _, object := range objects {
		resources = append(resources, store.KubernetesPostureResource{Namespace: "default", Name: "request-of-" + object, UID: "request-of-" + object,
			ResourceVersion: "1", State: "failed", Reason: "refused", ParentUID: object, ParentName: object})
	}
	if err := f.st.WithTenant(f.t.Context(), tenantA, func(tx pgx.Tx) error {
		return f.st.ApplyKubernetesControllerPostureTx(f.t.Context(), tx, store.KubernetesControllerPosture{
			TenantID: tenantA, ControllerID: "0c0c0c0c-0000-4000-8000-00000000c001", ClusterID: renewalCluster,
			Capability: store.KubernetesPostureCertManagerRequests, ReportID: "0c0c0c0c-0000-4000-8000-00000000c003",
			ReconcileComplete: complete, FailureCode: failure, ReconcileIntervalSeconds: 60, Resources: resources, ReportedAt: at, EventSequence: f.seq,
		})
	}); err != nil {
		f.t.Fatal(err)
	}
}

// chain adds the certificates of a client that asked again every step, the newest one started
// at newest, from the oldest to the newest.
func (f *renewalFleet) chain(prefix, tenant, name, source, key string, step time.Duration, newest time.Time, count int) {
	for k := count - 1; k >= 0; k-- {
		f.add(renewalCert{tenant: tenant, label: fmt.Sprintf("%s-%d", prefix, k), name: name, source: source, key: key,
			start: newest.Add(-time.Duration(k) * step)})
	}
}

// status reads one certificate: its status and when it was superseded.
func (f *renewalFleet) status(label string) (string, *time.Time) {
	f.t.Helper()
	c, err := f.st.GetCertificate(f.t.Context(), tenantA, f.ids[label])
	if err != nil {
		f.t.Fatal(err)
	}
	return c.Status, c.RenewedAt
}

func (f *renewalFleet) wantStatus(label, want string) {
	f.t.Helper()
	if got, _ := f.status(label); got != want {
		f.t.Errorf("%s is %s; want %s", label, got, want)
	}
}

// warned are the labels of the certificates that the warning sweep would name at now.
func (f *renewalFleet) warned(tenant string, now time.Time) []string {
	f.t.Helper()
	certs, err := f.st.ListAlertableCertificates(f.t.Context(), tenant, now, now.Add(alertWindow))
	if err != nil {
		f.t.Fatal(err)
	}
	var out []string
	for _, c := range certs {
		out = append(out, f.label(c.ID))
	}
	slices.Sort(out)
	return out
}

// needingAction are the labels that the needs_action list names at now; the count and the
// estate must say the same number.
func (f *renewalFleet) needingAction(tenant string, now time.Time) []string {
	f.t.Helper()
	ctx := f.t.Context()
	certs, err := f.st.SearchOrderedCertificatesPage(ctx, tenant, store.ZeroUUID, nil, 1000, nil, nil, "", store.CertificateOrder("expires_asc"), &now, "")
	if err != nil {
		f.t.Fatal(err)
	}
	count, err := f.st.CountMatchingCertificates(ctx, tenant, nil, nil, "", &now, "")
	if err != nil {
		f.t.Fatal(err)
	}
	estate, err := f.st.CertificateEstate(ctx, tenant, now)
	if err != nil {
		f.t.Fatal(err)
	}
	wantPageFacts(f.t, f.st, tenant, now)
	if count != len(certs) || estate.Renewal.NeedsAction != len(certs) {
		f.t.Fatalf("the list names %d certificates, the count says %d and the estate %d", len(certs), count, estate.Renewal.NeedsAction)
	}
	var out []string
	for _, c := range certs {
		out = append(out, f.label(c.ID))
	}
	slices.Sort(out)
	return out
}

func (f *renewalFleet) label(id string) string {
	for label, candidate := range f.ids {
		if candidate == id {
			return label
		}
	}
	return id
}

func wantLabels(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("%s: got %v, want %v", what, got, want)
	}
}

const estKey = "protocol-issue:est:x"

// A device that renews on time raises no warning and is no work for anybody, whether its
// older certificate still runs or has ended. Before, each of them warned the moment it was
// issued, and each was work as soon as it ended. The certificates that it replaced are
// superseded, so none of them counts as expired.
func TestClientRenewedOnTimeIsNeitherWarnedNorWork(t *testing.T) {
	f := newRenewalFleet(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	f.chain("device", "", "device.example.test", "", estKey, renewalStep, now.Add(-12*time.Hour), 6)
	f.wantStatus("device-0", "active")
	f.wantStatus("device-1", "superseded")
	f.wantStatus("device-5", "superseded")
	for _, at := range []time.Time{now, now.Add(13 * time.Hour), now.Add(40 * time.Hour)} {
		wantLabels(t, "warned", f.warned(tenantA, at))
		wantLabels(t, "needs action", f.needingAction(tenantA, at))
	}
}

// A client that asks for a new certificate a third into the life of the last one, every
// time, and one early renewal that a person forced, are not late.
func TestEarlyRenewalsAreNotLate(t *testing.T) {
	f := newRenewalFleet(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	f.chain("third", "", "third.example.test", "", estKey, renewalLife/3, now.Add(-2*time.Hour), 8)
	f.chain("forced", "", "forced.example.test", "", estKey, 40*time.Hour, now.Add(-2*time.Hour), 1)
	f.add(renewalCert{label: "forced-old", name: "forced.example.test", key: estKey, start: now.Add(-50 * time.Hour)})
	for _, at := range []time.Time{now, now.Add(6 * time.Hour), now.Add(20 * time.Hour)} {
		wantLabels(t, "warned", f.warned(tenantA, at))
		wantLabels(t, "needs action", f.needingAction(tenantA, at))
	}
}

// Two hosts that enrolled a third of a lifetime apart for one name: neither is late while
// they both renew. A renewal by one counts for the name.
func TestTwoHostsEnrolledApartAreNotLateWhileTheyRenew(t *testing.T) {
	f := newRenewalFleet(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	f.chain("a", "", "pool.example.test", "", estKey, renewalStep, now.Add(-12*time.Hour), 5)
	f.chain("b", "", "pool.example.test", "", estKey, renewalStep, now.Add(-12*time.Hour-renewalLife/3), 5)
	for _, at := range []time.Time{now, now.Add(6 * time.Hour), now.Add(13 * time.Hour), now.Add(20 * time.Hour)} {
		wantLabels(t, "warned", f.warned(tenantA, at))
		wantLabels(t, "needs action", f.needingAction(tenantA, at))
	}
}

// A device that stops is warned about once, when its last certificate enters its last
// quarter; it is work from then until one lifetime after the end, and history after that.
func TestClientThatStoppedRenewingIsWarnedAndThenForgotten(t *testing.T) {
	f := newRenewalFleet(t)
	start := time.Now().UTC().Truncate(time.Microsecond)
	f.chain("device", "", "device.example.test", "", estKey, renewalStep, start, 4)
	end := start.Add(renewalLife)
	quarter := end.Add(-renewalLife / 4)

	wantLabels(t, "warned before the last quarter", f.warned(tenantA, quarter.Add(-time.Minute)))
	wantLabels(t, "needs action before the last quarter", f.needingAction(tenantA, quarter.Add(-time.Minute)))
	wantLabels(t, "warned in the last quarter", f.warned(tenantA, quarter), "device-0")
	wantLabels(t, "needs action in the last quarter", f.needingAction(tenantA, quarter), "device-0")
	wantLabels(t, "needs action when it has ended", f.needingAction(tenantA, end.Add(time.Hour)), "device-0")
	wantLabels(t, "needs action just before one lifetime has passed", f.needingAction(tenantA, end.Add(renewalLife-time.Minute)), "device-0")
	wantLabels(t, "needs action after one lifetime", f.needingAction(tenantA, end.Add(renewalLife+time.Minute)))
	// Its warning is not repeated once stamped.
	if err := f.st.WithTenant(t.Context(), tenantA, func(tx pgx.Tx) error {
		return f.st.MarkCertificateAlertedTx(t.Context(), tx, tenantA, f.ids["device-0"], quarter)
	}); err != nil {
		t.Fatal(err)
	}
	wantLabels(t, "warned again", f.warned(tenantA, quarter.Add(time.Hour)))
}

// A long-lived certificate of a stopped client is late a quarter, or the alert window,
// before its end, and at most 30 days after it is history.
func TestClientRenewedLeadAndRetentionFollowTheLifetime(t *testing.T) {
	f := newRenewalFleet(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	year := 365 * 24 * time.Hour
	f.add(renewalCert{label: "year", name: "year.example.test", key: "protocol-issue:acme:x", start: now.Add(-year + 20*24*time.Hour), life: year})
	// 20 days before its end: outside the 14 days of the warning, inside the 30 of the work.
	wantLabels(t, "warned", f.warned(tenantA, now))
	wantLabels(t, "needs action", f.needingAction(tenantA, now), "year")
	wantLabels(t, "warned 13 days before its end", f.warned(tenantA, now.Add(7*24*time.Hour)), "year")
	end := now.Add(20 * 24 * time.Hour)
	wantLabels(t, "needs action 29 days after its end", f.needingAction(tenantA, end.Add(29*24*time.Hour)), "year")
	wantLabels(t, "needs action 31 days after its end", f.needingAction(tenantA, end.Add(31*24*time.Hour)))
}

// What the Kubernetes issuer signed carries no issuance key; the provenance that a cluster
// reported names it, and names the Certificate object that asked for it. The same
// certificate without provenance is a manual one.
func TestKubernetesCertificateFromTheIssuerIsClientRenewed(t *testing.T) {
	f := newRenewalFleet(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	for k := 3; k >= 0; k-- {
		f.add(renewalCert{label: fmt.Sprintf("healthy-%d", k), name: "healthy.example.test", source: "issued", provenance: "object-healthy",
			start: now.Add(-12*time.Hour - time.Duration(k)*renewalStep)})
	}
	f.add(renewalCert{label: "stopped", name: "stopped.example.test", source: "issued", provenance: "object-stopped", start: now.Add(-60 * time.Hour)})
	f.add(renewalCert{label: "manual", name: "manual.example.test", source: "issued", start: now.Add(-60 * time.Hour)})
	// The object says which are replaced, with no half life to wait for.
	f.wantStatus("healthy-3", "superseded")
	f.wantStatus("healthy-1", "superseded")
	f.wantStatus("healthy-0", "active")
	wantLabels(t, "warned", f.warned(tenantA, now), "stopped", "manual")
	wantLabels(t, "needs action", f.needingAction(tenantA, now), "stopped", "manual")
	estate, err := f.st.CertificateEstate(t.Context(), tenantA, now)
	if err != nil {
		t.Fatal(err)
	}
	if estate.Renewal.ClientRenewed != 2 || estate.Renewal.Manual != 1 {
		t.Errorf("renewal counts %+v; want 2 renewed by their clients and 1 manual", estate.Renewal)
	}
}

// A complete report of the cluster without a certificate says that its object is gone, and
// nobody has to renew it. A controller that stopped sends no such report, and one that could
// not read everything does not say so either.
func TestCertificateOfADeletedKubernetesObjectIsNotLate(t *testing.T) {
	f := newRenewalFleet(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	f.add(renewalCert{label: "deleted", name: "preview.example.test", source: "issued", provenance: "object-preview", start: now.Add(-60 * time.Hour)})
	wantLabels(t, "warned while the cluster is silent", f.warned(tenantA, now), "deleted")
	f.reconcile(now.Add(-time.Hour), false)
	wantLabels(t, "warned after an incomplete report", f.warned(tenantA, now), "deleted")
	wantLabels(t, "needs action after an incomplete report", f.needingAction(tenantA, now), "deleted")
	f.reconcile(now, true, "object-other", "object-preview")
	wantLabels(t, "warned when the request for a new one fails", f.warned(tenantA, now), "deleted")
	f.reconcile(now, true, "object-other")
	wantLabels(t, "warned after a complete report without it", f.warned(tenantA, now))
	wantLabels(t, "needs action after a complete report without it", f.needingAction(tenantA, now))
}

// A cluster can report a certificate before the inventory has it, for example one of another
// authority that a scan finds later. It is replaced all the same.
func TestKubernetesObjectSupersedesWhatIsRecordedAfterItsReport(t *testing.T) {
	f := newRenewalFleet(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	// The next two certificates get the fingerprints 1 and 2.
	f.reportFromCluster(tenantA, fmt.Sprintf("%064x", 1), "older", "object-app")
	f.reportFromCluster(tenantA, fmt.Sprintf("%064x", 2), "newer", "object-app")
	f.add(renewalCert{label: "older", name: "app.example.test", source: "discovery:network", start: now.Add(-40 * time.Hour)})
	f.wantStatus("older", "active")
	f.add(renewalCert{label: "newer", name: "app.example.test", source: "discovery:network", start: now.Add(-10 * time.Hour)})
	f.wantStatus("older", "superseded")
	f.wantStatus("newer", "active")
}

// The newer certificate of a Kubernetes object supersedes the older whichever is reported first.
func TestKubernetesObjectSupersedesInEitherOrder(t *testing.T) {
	f := newRenewalFleet(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	newer := renewalCert{label: "newer", name: "app.example.test", source: "issued", provenance: "object-app", start: now.Add(-10 * time.Hour)}
	older := renewalCert{label: "older", name: "app.example.test", source: "issued", provenance: "object-app", start: now.Add(-40 * time.Hour)}
	f.add(newer)
	f.add(older)
	f.wantStatus("older", "superseded")
	f.wantStatus("newer", "active")
	if _, at := f.status("older"); at == nil || !at.Equal(f.clock.Add(-time.Second)) {
		t.Errorf("the older certificate was superseded at %v; want the report of the newer one", at)
	}
}

// A workload proves itself again for each certificate, and its replicas come and go; they
// are neither superseded nor late.
func TestAttestedAndBrokeredCertificatesAreNeverWarnedOrWork(t *testing.T) {
	f := newRenewalFleet(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	f.add(renewalCert{label: "attested-old", name: "pod.example.test", source: "attested:spiffe", key: "attested-issue:a", start: now.Add(-100 * time.Hour)})
	f.add(renewalCert{label: "attested", name: "pod.example.test", source: "attested:spiffe", key: "attested-issue:b", start: now.Add(-60 * time.Hour)})
	f.add(renewalCert{label: "brokered", name: "agent.example.test", source: "broker:x", key: "broker-issue:c", start: now.Add(-60 * time.Hour)})
	f.add(renewalCert{label: "proof", name: "job.example.test", source: "attested:k8s_psat", key: "attested-proof:v1:d", start: now.Add(-71 * time.Hour)})
	f.add(renewalCert{label: "pipeline", name: "job.example.test", source: "attested:github_oidc", key: "attested-github-attempt:v1:e", start: now.Add(-100 * time.Hour)})
	f.wantStatus("attested-old", "active")
	wantLabels(t, "warned", f.warned(tenantA, now))
	wantLabels(t, "needs action", f.needingAction(tenantA, now))
	// They are meant to end, so none of them counts as expired, either.
	health, err := f.st.CertificateHealth(t.Context(), tenantA, now, 25)
	if err != nil {
		t.Fatal(err)
	}
	if health.Summary.ExpectedEphemeral != 5 || health.Summary.Expired != 0 || health.Summary.Expiring30d != 0 || len(health.Expiring) != 0 {
		t.Errorf("the health view counts %+v; want 5 that are meant to end and nothing else", health.Summary)
	}
	estate, err := f.st.CertificateEstate(t.Context(), tenantA, now)
	if err != nil {
		t.Fatal(err)
	}
	if estate.Renewal != (store.CertificateRenewalCounts{}) || estate.WithoutOwner != 0 {
		t.Errorf("the estate counts %+v and %d without an owner; want none", estate.Renewal, estate.WithoutOwner)
	}
	total, err := f.st.CountMatchingCertificates(t.Context(), tenantA, nil, &now, "", nil, "")
	if err != nil || total != 0 {
		t.Errorf("%d certificates are listed as expired, %v; want none", total, err)
	}
}

// A crypto migration names the certificate that it replaces, through the same issuer. Nobody
// asks for the next one, so it is a manual certificate and replaces nothing by its name.
func TestMigrationCertificateIsNotAClients(t *testing.T) {
	f := newRenewalFleet(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	f.add(renewalCert{label: "client", name: "site.example.test", source: "protocol:acme", key: "protocol-issue:acme:x", start: now.Add(-70 * time.Hour)})
	f.add(renewalCert{label: "migrated", name: "site.example.test", source: "protocol:acme", key: "protocol-issue:licensed-crypto-migration:run:asset", start: now.Add(-30 * time.Hour), life: renewalLife / 2})
	f.wantStatus("client", "active")
	wantLabels(t, "warned", f.warned(tenantA, now), "client", "migrated")
	wantLabels(t, "needs action", f.needingAction(tenantA, now), "client", "migrated")
}

// Many clients leave the subject empty. Each is known by its alternative names, and a
// certificate that names nobody is left alone.
func TestClientsWithoutASubjectAreToldApartByTheirNames(t *testing.T) {
	f := newRenewalFleet(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	const key = "protocol-issue:acme:x"
	f.add(renewalCert{label: "a-old", san: "a.example.test", source: "protocol:acme", key: key, start: now.Add(-60 * time.Hour)})
	f.add(renewalCert{label: "b-old", san: "b.example.test", source: "protocol:acme", key: key, start: now.Add(-60 * time.Hour)})
	f.add(renewalCert{label: "nameless-old", nameless: true, source: "protocol:acme", key: key, start: now.Add(-60 * time.Hour)})
	f.add(renewalCert{label: "a-new", san: "a.example.test", source: "protocol:acme", key: key, start: now.Add(-2 * time.Hour)})
	f.add(renewalCert{label: "nameless-new", nameless: true, source: "protocol:acme", key: key, start: now.Add(-2 * time.Hour)})
	f.wantStatus("a-old", "superseded")
	f.wantStatus("b-old", "active")
	f.wantStatus("nameless-old", "active")
	f.wantStatus("a-new", "active")
}

// A client goes on asking over the same protocol when its profile moves to another
// authority; its old certificate is replaced then too.
func TestClientRenewsThroughAnotherAuthority(t *testing.T) {
	f := newRenewalFleet(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	f.add(renewalCert{label: "before", name: "site.example.test", source: "protocol:acme", key: "protocol-issue:acme:x", start: now.Add(-60 * time.Hour)})
	f.add(renewalCert{label: "after", name: "site.example.test", source: "external-ca:0c0c0c0c-0000-4000-8000-00000000ca01", protocol: "acme", key: "protocol-issue:acme:y", start: now.Add(-10 * time.Hour)})
	f.wantStatus("before", "superseded")
	wantLabels(t, "warned", f.warned(tenantA, now))
}

// Nobody renews a certificate that was imported or issued by hand: it keeps warning within
// the alert window and is work from 30 days before its end. One that trstctl issued with a
// shorter life leaves a person its last third instead, so that it is no work on its first
// day. It does not replace a client's certificate for the same names, and is not replaced
// by one.
func TestManualCertificateKeepsItsWarningAndItsWork(t *testing.T) {
	f := newRenewalFleet(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	f.add(renewalCert{label: "soon", name: "soon.example.test", source: "import", start: now.Add(-60 * 24 * time.Hour), life: 70 * 24 * time.Hour})
	f.add(renewalCert{label: "later", name: "later.example.test", source: "import", start: now.Add(-24 * time.Hour), life: 40 * 24 * time.Hour})
	f.add(renewalCert{label: "ended", name: "ended.example.test", source: "import", start: now.Add(-100 * 24 * time.Hour), life: 90 * 24 * time.Hour})
	wantLabels(t, "warned", f.warned(tenantA, now), "soon")
	wantLabels(t, "needs action", f.needingAction(tenantA, now), "soon", "ended")
	f.add(renewalCert{label: "month", name: "month.example.test", source: "issued", key: "issue:month", start: now, life: 30 * 24 * time.Hour})
	wantLabels(t, "needs action when it was just issued", f.needingAction(tenantA, now), "soon", "ended")
	wantLabels(t, "needs action after 19 days", f.needingAction(tenantA, now.Add(19*24*time.Hour)), "soon", "ended", "later")
	wantLabels(t, "needs action after 21 days", f.needingAction(tenantA, now.Add(21*24*time.Hour)), "soon", "ended", "later", "month")
	f.add(renewalCert{label: "same-name", name: "soon.example.test", source: "import", key: estKey, start: now.Add(-1 * time.Hour)})
	f.wantStatus("soon", "active")
}

// A client's certificate is replaced only by one of the same tenant and source.
func TestClientRenewalDoesNotCrossTenantsOrSources(t *testing.T) {
	f := newRenewalFleet(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	f.add(renewalCert{label: "old", name: "shared.example.test", key: estKey, start: now.Add(-60 * time.Hour)})
	f.add(renewalCert{tenant: tenantB, label: "other-tenant", name: "shared.example.test", key: estKey, start: now.Add(-5 * time.Hour)})
	f.add(renewalCert{label: "other-source", name: "shared.example.test", source: "protocol:scep", key: "protocol-issue:scep:x", start: now.Add(-5 * time.Hour)})
	f.wantStatus("old", "active")
	wantLabels(t, "needs action for the tenant with one certificate", f.needingAction(tenantA, now), "old")
	wantLabels(t, "needs action for the other tenant", f.needingAction(tenantB, now))
	f.add(renewalCert{label: "renewal", name: "shared.example.test", key: estKey, start: now.Add(-5 * time.Hour)})
	f.wantStatus("old", "superseded")
	f.wantStatus("other-source", "active")
	wantLabels(t, "needs action after the renewal", f.needingAction(tenantA, now))
}

// The same history gives the same rows whatever the order in which it is recorded.
func TestClientRenewalDoesNotDependOnTheOrderOfRecording(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	newest := now.Add(-12 * time.Hour)
	outcome := func(order []int) map[int]string {
		f := newRenewalFleet(t)
		for _, k := range order {
			f.add(renewalCert{label: fmt.Sprint(k), name: "order.example.test", key: estKey, start: newest.Add(-time.Duration(k) * renewalStep)})
		}
		out := map[int]string{}
		for k := range 5 {
			out[k], _ = f.status(fmt.Sprint(k))
		}
		return out
	}
	forward := outcome([]int{4, 3, 2, 1, 0})
	// A successor counts whatever became of it, so a revoked one is one too.
	f := newRenewalFleet(t)
	f.add(renewalCert{label: "successor", name: "late.example.test", key: estKey, start: newest})
	if err := f.st.WithTenant(t.Context(), tenantA, func(tx pgx.Tx) error {
		return f.st.SetCertificateRevokedTx(t.Context(), tx, tenantA, fmt.Sprintf("%064x", 1), "keyCompromise", now)
	}); err != nil {
		t.Fatal(err)
	}
	f.add(renewalCert{label: "arrived-later", name: "late.example.test", key: estKey, start: newest.Add(-renewalStep)})
	f.wantStatus("arrived-later", "superseded")
	f.wantStatus("successor", "revoked")
	for _, order := range [][]int{{0, 1, 2, 3, 4}, {2, 4, 0, 3, 1}, {1, 0, 4, 2, 3}} {
		if got := outcome(order); !maps.Equal(got, forward) {
			t.Errorf("recorded in order %v the statuses are %v; in time order %v", order, got, forward)
		}
	}
	if forward[0] != "active" || forward[1] != "superseded" || forward[2] != "superseded" {
		t.Errorf("statuses %v", forward)
	}
}

// A revoked predecessor stays revoked, and a superseded certificate can still be revoked and found.
func TestRevokedAndSupersededClientCertificates(t *testing.T) {
	f := newRenewalFleet(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Microsecond)
	f.add(renewalCert{label: "revoked", name: "r.example.test", key: estKey, start: now.Add(-100 * time.Hour)})
	f.add(renewalCert{label: "plain", name: "r.example.test", key: estKey, start: now.Add(-99 * time.Hour)})
	revoke := func(label string) {
		t.Helper()
		if err := f.st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return f.st.SetCertificateRevokedTx(ctx, tx, tenantA, fmt.Sprintf("%064x", mustIndex(f, label)), "superseded", now)
		}); err != nil {
			t.Fatal(err)
		}
	}
	revoke("revoked")
	f.add(renewalCert{label: "newer", name: "r.example.test", key: estKey, start: now.Add(-20 * time.Hour)})
	f.wantStatus("revoked", "revoked")
	f.wantStatus("plain", "superseded")
	revoke("plain")
	f.wantStatus("plain", "revoked")
	found, err := f.st.SearchCertificatesPage(ctx, tenantA, store.ZeroUUID, nil, 10, nil, nil, "r.example.test")
	if err != nil || len(found) != 3 {
		t.Errorf("a search for the name finds %d certificates, %v; want all 3", len(found), err)
	}
}

func mustIndex(f *renewalFleet, label string) int {
	var n int
	_, _ = fmt.Sscanf(f.ids[label][len(f.ids[label])-12:], "%d", &n)
	return n
}

// The Expired number of the health view, its bucket, its link and its list agree, because a
// certificate that its client replaced is no longer active: 20 devices that renewed three
// times, and one that stopped.
func TestExpiredNumberListAndTotalAgreeForADeviceFleet(t *testing.T) {
	f := newRenewalFleet(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Microsecond)
	for device := range 20 {
		newest := now.Add(-12 * time.Hour)
		if device == 0 {
			newest = now.Add(-5 * renewalLife) // the one that stopped
		}
		f.chain(fmt.Sprintf("device%d", device), "", fmt.Sprintf("device-%d.example.test", device), "", estKey, renewalStep, newest, 4)
	}
	health, err := f.st.CertificateHealth(ctx, tenantA, now, 25)
	if err != nil {
		t.Fatal(err)
	}
	if health.Summary.Expired != 1 || health.ExpiryBuckets[0].Count != 1 {
		t.Errorf("the health view counts %d expired, its bucket %d; want 1", health.Summary.Expired, health.ExpiryBuckets[0].Count)
	}
	for _, source := range health.SourceBreakdown {
		if source.Source == "protocol:est" && source.Expired != 1 {
			t.Errorf("the source breakdown counts %d expired; want 1", source.Expired)
		}
	}
	list, err := f.st.SearchCertificatesPage(ctx, tenantA, store.ZeroUUID, nil, 100, nil, &now, "")
	if err != nil {
		t.Fatal(err)
	}
	total, err := f.st.CountMatchingCertificates(ctx, tenantA, nil, &now, "", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || total != 1 || list[0].ID != f.ids["device0-0"] {
		t.Errorf("the expired list has %d certificates and the total says %d; want only the last certificate of the device that stopped", len(list), total)
	}
}
