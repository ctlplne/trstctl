// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/crypto"
)

func ordersTrace(t *testing.T, c cbom.ApplicationCatalog, backends []*cloudLoadBalancer, observed time.Time, wrong bool) (cbom.ApplicationCatalog, []string) {
	t.Helper()
	root := t.TempDir()
	file := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	encode := func(data any) []byte {
		raw, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	run := func(args ...string) []byte {
		t.Helper()
		var out, diag bytes.Buffer
		if exit := cli.Run(t.Context(), args, cli.Env{}, bytes.NewReader(nil), &out, &diag); exit != 0 {
			t.Fatalf("trace CLI exit %d: %s", exit, diag.String())
		}
		return out.Bytes()
	}
	digest := func(raw []byte) string { return "sha256:" + crypto.SHA256Hex(raw) }
	src := []byte("import hashlib\ndef receipt(b): return hashlib.sha256(b).digest()\n")
	file("orders.py", src)
	report := run("cbom", "scan-source", root)
	svc := c.Services[0]
	image := digest([]byte("orders-release"))
	manifest := map[string]any{"version": 1, "tenant_id": c.TenantID, "application_id": c.ApplicationID, "service": svc.Service, "environment": svc.Environment,
		"source_report": digest(report), "commit": strings.Repeat("b", 40), "repository": "example/orders", "image_digest": image, "built_at": observed.Add(-time.Hour),
		"inputs": []cbom.BuildInput{{File: "orders.py", Digest: digest(src), Library: "hashlib", Version: "3.13"}, {Library: "unused", Version: "4.1"}}}
	cert := svc.Certificates[0]
	var instances []cbom.RuntimeInstance
	for i, target := range cert.Targets {
		instances = append(instances, cbom.RuntimeInstance{IdentityID: cert.IdentityID, TargetID: target.TargetID, Revision: target.Revision, Address: backends[i].addr, Process: "orders-worker", ImageDigest: image, ObservedAt: observed})
	}
	c.Revision = "process-current"
	if wrong {
		instances[2].ImageDigest = digest([]byte("previous-image"))
		c.Revision = "process-outdated"
	}
	processes := map[string]any{"version": 1, "tenant_id": c.TenantID, "application_id": c.ApplicationID, "service": svc.Service, "environment": svc.Environment, "instances": instances}
	args := []string{"cbom", "trace-application", "--catalog", file("catalog.json", encode(c)), "--build", file("build.json", encode(manifest)), "--runtime", file("processes.json", encode(processes)), "--source-report", file("orders.cdx.json", report)}
	raw := run(args...)
	var reviewed cbom.ApplicationCatalog
	if err := cbom.DecodeApplicationCatalog(raw, &reviewed); err != nil {
		t.Fatal(err)
	}
	args[3] = file("reviewed.json", encode(reviewed))
	run(append(args, "--check")...)
	return reviewed, []string{args[5], args[7], args[9]}
}

func checkTraceLimits(t *testing.T, report []byte) {
	t.Helper()
	if !bytes.Contains(report, []byte("build_and_runtime_supplied")) || !bytes.Contains(report, []byte("function_execution_unconfirmed")) || bytes.Contains(report, []byte("source_and_build_unlinked")) {
		t.Fatal("signed evidence does not distinguish supplied build records from actual observations")
	}
}
