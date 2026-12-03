// SPDX-License-Identifier: BUSL-1.1

package k8s

import (
	"testing"
	"time"
)

// C0255: the requester's annotations choose a namespaced Issuer, but they must
// not choose a looser lifetime cap than the ClusterIssuer of the same name.
func TestC0255CSRAnnotationsCannotPickALooserTTLCap(t *testing.T) {
	c := &IssuerController{group: "trstctl.com"}
	clusterIssuers := map[string]issuerConfig{"pki": {ttlCap: time.Hour}}
	issuers := map[string]issuerConfig{"team-a/pki": {}, "team-b/pki": {ttlCap: 48 * time.Hour}, "team-a/other": {ttlCap: time.Minute}}
	for name, annotations := range map[string]map[string]any{
		"no annotations":         nil,
		"cluster issuer":         {"trstctl.com/issuer-kind": "ClusterIssuer"},
		"issuer with no cap":     {"trstctl.com/issuer-kind": "Issuer", "trstctl.com/issuer-namespace": "team-a"},
		"issuer with a long cap": {"trstctl.com/issuer-kind": "Issuer", "trstctl.com/issuer-namespace": "team-b"},
	} {
		csr := map[string]any{"spec": map[string]any{"signerName": "trstctl.com/pki"}, "metadata": map[string]any{"annotations": annotations}}
		if annotations == nil {
			csr["metadata"] = map[string]any{}
		}
		config, ok, reason := c.csrIssuerConfig(csr, issuers, clusterIssuers)
		if !ok || reason != "" || config.ttlCap != time.Hour {
			t.Fatalf("%s: ok=%v reason=%q cap=%v, want the strictest cap of one hour", name, ok, reason, config.ttlCap)
		}
	}
}
