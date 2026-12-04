// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

func c0323Batch(t *testing.T, raw string) []kubernetesAuditEvent {
	t.Helper()
	var batch kubernetesAuditEventList
	if err := json.Unmarshal([]byte(raw), &batch); err != nil {
		t.Fatal(err)
	}
	return batch.Items
}

// TestC0323ClusterWideSecretListReadsEveryDecoy proves an all-namespaces
// Secrets list or watch is reported against the decoy, and the generated audit
// policy selects it.
func TestC0323ClusterWideSecretListReadsEveryDecoy(t *testing.T) {
	decoys := []store.HoneyToken{{ID: "d1", K8sCluster: "prod-eu", K8sNamespace: "ci", K8sServiceAccount: "deployer", K8sSecret: "deployer-token"}}
	events := c0323Batch(t, `{"items":[
	 {"auditID":"1","stage":"ResponseComplete","verb":"list","requestURI":"/api/v1/secrets","user":{"username":"mallory"},"sourceIPs":["10.0.0.9"],"objectRef":{"resource":"secrets"},"responseStatus":{"code":200}},
	 {"auditID":"2","stage":"ResponseComplete","verb":"get","requestURI":"/api/v1/secrets","user":{"username":"mallory"},"objectRef":{"resource":"secrets"},"responseStatus":{"code":200}},
	 {"auditID":"3","stage":"ResponseComplete","verb":"watch","user":{"username":"system:kube-controller-manager"},"objectRef":{"resource":"secrets"},"responseStatus":{"code":200}}]}`)
	hits := matchKubernetesDecoyEvents(decoys, events)
	if len(hits) != 1 || hits[0].reader != "mallory from 10.0.0.9" {
		t.Fatalf("hits = %+v; want the all-namespaces list only", hits)
	}
	if rules := kubernetesDecoyAuditRules(decoys[0]); !strings.Contains(rules, `verbs: ["list", "watch"]`) || !strings.Contains(rules, `namespaces: [""]`) {
		t.Fatalf("audit rules lack the cluster-wide rule:\n%s", rules)
	}
}

// TestC0324DecoyHitsCoalescePerReader proves a batch of repeated reads by one
// reader records one event.
func TestC0324DecoyHitsCoalescePerReader(t *testing.T) {
	var hits []kubernetesDecoyHit
	for i := 0; i < 500; i++ {
		hits = append(hits, kubernetesDecoyHit{decoyID: "d1", reader: "mallory from 10.0.0.9", method: "token Secret read: get secrets (403)"})
	}
	hits = append(hits, kubernetesDecoyHit{decoyID: "d1", reader: "alice from 10.0.0.7"}, kubernetesDecoyHit{decoyID: "d2", reader: "mallory from 10.0.0.9"})
	if got := coalesceKubernetesDecoyHits(hits); len(got) != 3 {
		t.Fatalf("coalesced to %d hits, want 3", len(got))
	}
}

// TestC0324RecentDecoyReadersSuppressAcrossBatches proves a reader recorded in
// one batch is not recorded again in the window, and is after it.
func TestC0324RecentDecoyReadersSuppressAcrossBatches(t *testing.T) {
	var r recentDecoyReaders
	now := time.Now()
	if r.recent(now, "t1", "d1", "mallory") {
		t.Fatal("unseen reader reported recent")
	}
	r.mark(now, "t1", "d1", "mallory")
	if !r.recent(now.Add(time.Minute), "t1", "d1", "mallory") {
		t.Fatal("reader recorded a minute ago must be suppressed")
	}
	if r.recent(now.Add(time.Minute), "t2", "d1", "mallory") || r.recent(now.Add(time.Minute), "t1", "d1", "alice") {
		t.Fatal("suppression leaked to another tenant or reader")
	}
	if r.recent(now.Add(kubernetesDecoyReaderWindow+time.Second), "t1", "d1", "mallory") {
		t.Fatal("reader must be recorded again after the window")
	}
}
