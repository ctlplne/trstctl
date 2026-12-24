// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

type scaleCluster struct {
	certs     []transport.KubernetesPostureResource
	delivered map[string]bool
}

func scaleRequest(i, generation int) transport.KubernetesPostureResource {
	return transport.KubernetesPostureResource{
		Namespace: "apps", Name: fmt.Sprintf("web-%05d-%d", i, generation), UID: fmt.Sprintf("request-%05d-%d", i, generation),
		ResourceVersion: fmt.Sprint(generation), State: "ready", Reason: "signed",
		PublicHash: crypto.SHA256Hex([]byte(fmt.Sprintf("leaf %d %d", i, generation))),
		ParentUID:  fmt.Sprintf("certificate-%05d", i), ParentName: fmt.Sprintf("web-%05d", i),
	}
}

// next is what the controller reports: at most limit objects, the ones the control plane has not
// heard of first, then the others in name order.
func (c *scaleCluster) next(limit int) ([]transport.KubernetesPostureResource, int) {
	ordered := append([]transport.KubernetesPostureResource(nil), c.certs...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Name < ordered[j].Name })
	sort.SliceStable(ordered, func(i, j int) bool { return !c.delivered[ordered[i].UID] && c.delivered[ordered[j].UID] })
	total := len(ordered)
	if len(ordered) > limit {
		ordered = ordered[:limit]
	}
	for _, resource := range ordered {
		c.delivered[resource.UID] = true
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Name < ordered[j].Name })
	return ordered, total
}

func scaleReport(cluster string, resources []transport.KubernetesPostureResource, total int) *transport.KubernetesPostureRequest {
	section := transport.KubernetesPostureSection{Complete: true, Resources: resources}
	if total > len(resources) {
		section = transport.KubernetesPostureSection{FailureCode: "too_many", Resources: resources, Total: total}
	}
	empty := transport.KubernetesPostureSection{Complete: true, Resources: []transport.KubernetesPostureResource{}}
	return &transport.KubernetesPostureRequest{
		ReportID: uuid.NewString(), ClusterID: cluster, ReconcileIntervalSeconds: 30,
		CertificateSigning: empty, TrustBundles: empty,
		CertificateRequests: &section, NativeCertificates: &transport.KubernetesPostureSection{Complete: true, Resources: []transport.KubernetesPostureResource{}},
	}
}

// A cluster of 5,000 certificates that renews 200 of them each time. Every report is accepted,
// the control plane knows every certificate after three reports, a report of what did not
// change is not recorded, and what one renewal adds to the event log is a fraction of what
// recording the whole list added. The numbers are logged.
func TestServedKubernetesPostureOfALargeClusterCostsLittle(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withAgentChannel)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	channelCtx, cancelChannel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); h.srv.serveAgentChannel(channelCtx, ln) }()
	t.Cleanup(func() { cancelChannel(); <-done })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	dial := func(name string) (*transport.AgentClient, string) {
		agent := enrollAgent(t, h, name, "agent.trstctl.local")
		creds, err := agent.Credentials()
		if err != nil {
			t.Fatal(err)
		}
		conn, err := transport.Dial(ln.Addr().String(), creds)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		heartbeatEnrolledAgent(t, h, agent)
		return transport.NewAgentClient(conn), agentRowID(h.tenant, name)
	}
	client, _ := dial("k8s-scale-after")
	_, olderID := dial("k8s-scale-before")
	after, before := "sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("2", 64)

	const certificates, renewed, limit, cycles = 5000, 200, 2000, 5
	newCluster := func() *scaleCluster {
		c := &scaleCluster{delivered: map[string]bool{}}
		for i := range certificates {
			c.certs = append(c.certs, scaleRequest(i, 1))
		}
		return c
	}
	renew := func(c *scaleCluster, cycle int) {
		for k := range renewed {
			i := (cycle*renewed + k) % certificates
			c.certs[i] = scaleRequest(i, cycle+2)
		}
	}
	streamBytes := func() uint64 {
		stats, err := h.log.StreamStats(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return stats.Bytes
	}
	known := func(c *scaleCluster) int {
		fingerprints := make([]string, 0, len(c.certs))
		for _, resource := range c.certs {
			fingerprints = append(fingerprints, resource.PublicHash)
		}
		found, err := h.store.ListKubernetesCertificateProvenance(ctx, h.tenant, fingerprints)
		if err != nil {
			t.Fatal(err)
		}
		return len(found)
	}

	written := func(reportID string) int {
		var rows int
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM kubernetes_certificate_provenance WHERE tenant_id = $1 AND report_id = $2`, h.tenant, reportID).Scan(&rows)
		}); err != nil {
			t.Fatal(err)
		}
		return rows
	}

	// After: the report goes through the control plane as it is now.
	current := newCluster()
	for report := 1; report <= 4; report++ {
		resources, total := current.next(limit)
		if _, err := client.ReportKubernetesPosture(ctx, scaleReport(after, resources, total)); err != nil {
			t.Fatalf("report %d was refused: %v", report, err)
		}
		if report == 3 && known(current) != certificates {
			t.Fatalf("after three reports the control plane knows %d of %d certificates", known(current), certificates)
		}
	}
	rows, err := h.store.ListKubernetesControllerPosture(ctx, h.tenant, store.KubernetesPostureCertManagerRequests)
	if err != nil || len(rows) != 1 || rows[0].ReconcileComplete || rows[0].FailureCode != "too_many" || rows[0].Total != certificates || len(rows[0].Resources) != limit {
		t.Fatalf("a section that lists part of the cluster must say so: %+v err=%v", rows, err)
	}
	afterBytes, afterTime, afterRows := make([]uint64, cycles), make([]time.Duration, cycles), make([]int, cycles)
	for cycle := range cycles {
		renew(current, cycle)
		resources, total := current.next(limit)
		request := scaleReport(after, resources, total)
		start, grown := time.Now(), streamBytes()
		if _, err := client.ReportKubernetesPosture(ctx, request); err != nil {
			t.Fatalf("renewal %d was refused: %v", cycle+1, err)
		}
		afterTime[cycle], afterBytes[cycle], afterRows[cycle] = time.Since(start), streamBytes()-grown, written(request.ReportID)
	}
	// A report that says what the recorded one says is not recorded again.
	steady := time.Now()
	resources, total := current.next(limit)
	again := scaleReport(after, resources, total)
	if _, err := client.ReportKubernetesPosture(ctx, again); err != nil {
		t.Fatal(err)
	}
	recorded := streamBytes()
	again.ReportID = uuid.NewString()
	if _, err := client.ReportKubernetesPosture(ctx, again); err != nil {
		t.Fatal(err)
	}
	if streamBytes() != recorded {
		t.Fatalf("a report that says what the recorded one says added %d bytes to the event log", streamBytes()-recorded)
	}
	t.Logf("two reports of an unchanged cluster: %v, the second recorded nothing", time.Since(steady).Round(time.Millisecond))

	// Before: the same reports recorded as they were, every list in full.
	older := newCluster()
	beforeBytes, beforeTime, beforeRows := make([]uint64, cycles), make([]time.Duration, cycles), make([]int, cycles)
	record := func(request *transport.KubernetesPostureRequest) {
		t.Helper()
		report := projections.KubernetesControllerPostureReported{
			ReportID: request.ReportID, AgentID: olderID, ClusterID: request.ClusterID, ReconcileIntervalSeconds: 30,
			CertificateSigning: transportKubernetesPostureSection(request.CertificateSigning), TrustBundles: transportKubernetesPostureSection(request.TrustBundles),
		}
		requests, native := transportKubernetesPostureSection(*request.CertificateRequests), transportKubernetesPostureSection(*request.NativeCertificates)
		report.CertificateRequests, report.NativeCertificates = &requests, &native
		payload, err := projections.MarshalKubernetesPostureReport(report)
		if err != nil {
			t.Fatal(err)
		}
		ev, err := h.log.Append(ctx, events.Event{Type: projections.EventKubernetesControllerPostureReported, TenantID: h.tenant, Data: payload})
		if err != nil {
			t.Fatal(err)
		}
		if err := projections.New(h.store).Apply(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	for range 4 {
		resources, total := older.next(limit)
		record(scaleReport(before, resources, total))
	}
	for cycle := range cycles {
		renew(older, cycle)
		resources, total := older.next(limit)
		request := scaleReport(before, resources, total)
		start, grown := time.Now(), streamBytes()
		record(request)
		beforeTime[cycle], beforeBytes[cycle], beforeRows[cycle] = time.Since(start), streamBytes()-grown, written(request.ReportID)
	}

	var sumBefore, sumAfter uint64
	for cycle := range cycles {
		t.Logf("renewal %d of %d certificates in a cluster of %d: before %d bytes in the event log, %d provenance rows written, %v; after %d bytes, %d rows, %v",
			cycle+1, renewed, certificates, beforeBytes[cycle], beforeRows[cycle], beforeTime[cycle].Round(time.Millisecond),
			afterBytes[cycle], afterRows[cycle], afterTime[cycle].Round(time.Millisecond))
		sumBefore, sumAfter = sumBefore+beforeBytes[cycle], sumAfter+afterBytes[cycle]
	}
	t.Logf("per renewal: before %d bytes, after %d bytes (%.1f%%)", sumBefore/cycles, sumAfter/cycles, 100*float64(sumAfter)/float64(sumBefore))
	if sumAfter*2 > sumBefore {
		t.Fatalf("a renewal adds %d bytes to the event log, over half of the %d bytes that recording the whole list added", sumAfter/cycles, sumBefore/cycles)
	}
	if got := known(older); got != certificates {
		t.Fatalf("the full-list path knows %d certificates", got)
	}
}

// A report with every section at the size a controller sends, with the longest names that
// Kubernetes allows, passes the agent channel and the event log, in full and again as a
// difference.
func TestServedKubernetesPostureAtTheLimitFitsTheChannelAndTheEventLog(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withAgentChannel)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	channelCtx, cancelChannel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); h.srv.serveAgentChannel(channelCtx, ln) }()
	t.Cleanup(func() { cancelChannel(); <-done })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	agent := enrollAgent(t, h, "k8s-limit", "agent.trstctl.local")
	creds, err := agent.Credentials()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := transport.Dial(ln.Addr().String(), creds)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	heartbeatEnrolledAgent(t, h, agent)
	client := transport.NewAgentClient(conn)

	label := strings.Repeat("a", 60)
	// Only the first ten objects change between the two reports.
	entry := func(i, generation int) transport.KubernetesPostureResource {
		if i >= 10 {
			generation = 1
		}
		name := fmt.Sprintf("%s.%s.%s.%s%05d", label, label, label, strings.Repeat("b", 55), i)
		return transport.KubernetesPostureResource{
			Namespace: strings.Repeat("n", 63), Name: name, UID: fmt.Sprintf("%0128d", i),
			ResourceVersion: fmt.Sprintf("%0128d", generation), State: "ready", Reason: "signed", PublicHash: crypto.SHA256Hex([]byte(fmt.Sprint(i, generation))),
			ParentUID: fmt.Sprintf("p%0127d", i), ParentName: name,
		}
	}
	// How many of the longest objects the controller lists in each section (see
	// TestLimitSectionHoldsLongNamesToTheByteBudget in internal/agent/k8s).
	counts := map[string]int{"csr": 126, "bundles": 63, "requests": 221, "native": 326}
	section := func(name string, generation int) transport.KubernetesPostureSection {
		out := transport.KubernetesPostureSection{FailureCode: "too_many", Total: 5000, Resources: []transport.KubernetesPostureResource{}}
		for i := range counts[name] {
			resource := entry(i, generation)
			if name != "requests" {
				resource.ParentUID, resource.ParentName = "", ""
			}
			out.Resources = append(out.Resources, resource)
		}
		return out
	}
	report := func(generation int) *transport.KubernetesPostureRequest {
		requests, native := section("requests", generation), section("native", generation)
		return &transport.KubernetesPostureRequest{
			ReportID: uuid.NewString(), ClusterID: "sha256:" + strings.Repeat("3", 64), ReconcileIntervalSeconds: 30,
			CertificateSigning: section("csr", generation), TrustBundles: section("bundles", generation),
			CertificateRequests: &requests, NativeCertificates: &native,
		}
	}
	for i, generation := range []int{1, 2} {
		request := report(generation)
		encoded, _ := json.Marshal(request)
		if _, err := client.ReportKubernetesPosture(ctx, request); err != nil {
			t.Fatalf("report %d of %d bytes was refused: %v", i+1, len(encoded), err)
		}
		t.Logf("report %d: %d bytes on the channel", i+1, len(encoded))
	}
}
