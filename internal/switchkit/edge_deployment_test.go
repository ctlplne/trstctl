// SPDX-License-Identifier: BUSL-1.1
package switchkit

import (
	"encoding/json"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto/tlsprobe"
)

func publicDeploymentFixture(t *testing.T, name string) string {
	t.Helper()
	fixture, err := tlsprobe.NewServingTestServer(name)
	if err != nil {
		t.Fatal(err)
	}
	fixture.Close()
	return string(fixture.LeafPEM)
}

func TestAkamaiExportPreservesNetworkAndEveryPublicLeaf(t *testing.T) {
	primary := publicDeploymentFixture(t, "prod.example.test")
	second := publicDeploymentFixture(t, "additional.example.test")
	staged := publicDeploymentFixture(t, "stage.example.test")
	export, err := json.Marshal(map[string]any{
		"staging":    map[string]string{"certificate": staged, "trustChain": "not-a-leaf"},
		"production": map[string]any{"primaryCertificate": map[string]string{"certificate": primary}, "multiStackedCertificates": []map[string]string{{"certificate": second}, {"certificate": ""}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := Parse(export, nil)
	if err != nil || len(rows) != 4 {
		t.Fatalf("deployment export produced %d rows: %v", len(rows), err)
	}
	for i, want := range []string{primary, second, "", staged} {
		network := "Akamai CPS production"
		if i == 3 {
			network = "Akamai CPS staging"
		}
		row := rows[i]
		if row.Number != i+1 || row.Fields["certificate_pem"] != want || row.Fields["source_deployment_target"] != network || row.Fields["inventory_only"] != "true" {
			t.Fatalf("row %d recorded the wrong certificate, network or authority: %+v", i+1, row)
		}
	}
	for _, body := range []string{
		`{"unrelated":[{"certificate":"orphaned"}]}`,
		`{"certificates":[],"production":null}`,
		`{"production":null,"certificates":[]}`,
		`{"production":null,"production":null}`,
		`{"staging":{"certificate":"one","primaryCertificate":{"certificate":"two"}}}`,
		`{"staging":{"networkConfiguration":{},"unexpectedField":"one"}}`,
	} {
		if _, err := Parse([]byte(body), nil); err == nil {
			t.Errorf("ambiguous or unsupported export was accepted: %s", body)
		}
	}
	if rows, err := Parse([]byte(`{"production":null,"staging":null}`), nil); err != nil || len(rows) != 0 {
		t.Fatalf("explicitly empty deployment: %d rows, %v", len(rows), err)
	}
}

func TestAkamaiExportBoundsAllDeploymentRowsTogether(t *testing.T) {
	data, err := json.Marshal(map[string]any{"staging": map[string]string{"certificate": "leaf"}})
	if err != nil {
		t.Fatal(err)
	}
	export := strings.TrimSuffix(string(data), "}") + `,"production":{"multiStackedCertificates":[` + strings.Repeat(`{},`, MaxRows-1) + `{}]}}`
	if _, err := Parse([]byte(export), nil); err == nil || !strings.Contains(err.Error(), "rows") {
		t.Fatalf("oversized deployment: %v", err)
	}
}

func TestAviRequiresCompletePublicInventory(t *testing.T) {
	leaf := publicDeploymentFixture(t, "controller.example.test")
	body, err := json.Marshal(map[string]any{"type": "SSL_CERTIFICATE_TYPE_VIRTUALSERVICE", "status": "SSL_CERTIFICATE_FINISHED", "certificate": map[string]string{"certificate": leaf, "fingerprint": "unverified-vendor-fingerprint"}})
	if err != nil {
		t.Fatal(err)
	}
	valid := string(body)
	withID := strings.Replace(valid, "{", `{"uuid":"sslkeyandcertificate-one",`, 1)
	pending := strings.Replace(valid, "SSL_CERTIFICATE_FINISHED", "SSL_CERTIFICATE_PENDING", 1)
	rows, err := Parse([]byte(`{"count":2,"results":[`+valid+","+pending+`]}`), nil)
	if err != nil || len(rows) != 2 {
		t.Fatalf("controller reported two certificates: %d, %v", len(rows), err)
	}
	if rows[0].Fields["certificate_pem"] != leaf || rows[0].Fields["fingerprint_sha256"] != "" || rows[0].Fields["inventory_only"] != "true" ||
		rows[0].Fields["source_deployment_target"] != "" || sourceStatusRefusal(rows[1].Fields["certificate_status"]) == "" {
		t.Fatalf("incorrect certificate, binding or lifecycle evidence: %+v", rows)
	}
	for _, raw := range []string{
		`{"count":2,"results":[` + withID + "," + withID + `]}`,
		`{"count":3,"results":[` + valid + `]}`,
		`{"count":1,"next":"/api/sslkeyandcertificate?page=2","results":[` + valid + `]}`,
		`{"count":1,"results":[{"type":"VirtualMachine","name":"different object"}]}`,
		`{"count":1,"results":[{"type":"SSL_CERTIFICATE_TYPE_VIRTUALSERVICE","key":"fixture-value"}]}`,
		`{"count":1,"results":[{"type":"SSL_CERTIFICATE_TYPE_VIRTUALSERVICE","dynamic_params":[{"is_sensitive":true,"value":"sample"}]}]}`,
		`{"certificates":[],"count":1,"results":[` + valid + `]}`,
	} {
		if _, err := Parse([]byte(raw), nil); err == nil {
			t.Error("accepted incomplete, ambiguous or non-public controller export")
		}
	}
}

func TestDeploymentLeafRejectsConcatenatedCertificates(t *testing.T) {
	leaf := publicDeploymentFixture(t, "inventory.example.test")
	for _, input := range []string{leaf + leaf, leaf + "unexpected trailer"} {
		export, err := json.Marshal(map[string]any{"production": map[string]string{"certificate": input}})
		if err != nil {
			t.Fatal(err)
		}
		rows, err := Parse(export, nil)
		if err != nil || len(rows) != 1 {
			t.Fatalf("preview: %v", err)
		}
		report := Map(rows, nil, now)
		if report.Items[0].Outcome != OutcomeUnparseable || report.Items[0].Fingerprint != "" {
			t.Fatal("an ambiguous public certificate field entered the inventory preview")
		}
	}
}
