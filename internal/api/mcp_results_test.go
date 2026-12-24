// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/mcpserver"
)

// An approved call of a transit operation answers with its result and never
// with the data that was sent.
func TestMCPTransitResultCarriesOutputOnly(t *testing.T) {
	for operation, body := range map[string]string{
		"encryptTransit": `{"ciphertext":"v1:abc","version":3}`,
		"rewrapTransit":  `{"ciphertext":"v2:def","version":4}`,
		"hmacTransit":    `{"hmac":"AAEC"}`,
		"signTransit":    `{"signature":"c2ln","public_der":"cHVi"}`,
	} {
		result, ok := mcpTransitResult("rest_probe", operation, http.StatusOK, []byte(body))
		if !ok || len(result.Findings) != 1 {
			t.Fatalf("%s: no result: %+v", operation, result)
		}
		attributes := result.Findings[0].Attributes
		if attributes["ciphertext"]+attributes["hmac"]+attributes["signature"] == "" {
			t.Fatalf("%s: the result is missing: %v", operation, attributes)
		}
	}
	if _, ok := mcpTransitResult("rest_probe", "decryptTransit", http.StatusOK, []byte(`{"plaintext":"c2VjcmV0"}`)); ok {
		t.Fatal("decrypt answered through the transit result")
	}
	big := `{"ciphertext":"` + strings.Repeat("a", mcpTransitOutputLimit+1) + `"}`
	result, ok := mcpTransitResult("rest_probe", "encryptTransit", http.StatusOK, []byte(big))
	if !ok || len(result.Findings[0].Attributes) != 0 {
		t.Fatalf("an oversized result was returned: %+v", result.Findings)
	}
}

// Opening a terminal tells the caller the terminal's id: the other terminal
// tools cannot be used without it.
func TestMCPOpenTerminalAnswersWithItsID(t *testing.T) {
	a := typedFactsAPI()
	var tool mcpserver.RESTTool
	for _, rt := range a.routes() {
		if rt.opID == "openPAMTerminal" {
			tool = mcpserver.RESTTool{Method: rt.method, Path: rt.path, OperationID: rt.opID, Mutation: rt.mutation}
		}
	}
	const terminal, session = "4f6c5d20-0b3a-4d6f-9d52-6c1f6a0a1111", "5a6c5d20-0b3a-4d6f-9d52-6c1f6a0a2222"
	body := `{"id":"` + terminal + `","session_id":"` + session + `","cols":100,"rows":30}`
	result, ok := a.mcpTypedFacts("rest_open_pam_terminal", tool, http.StatusCreated, []byte(body))
	if !ok || len(result.Findings) == 0 || result.Findings[0].Attributes["id"] != terminal {
		t.Fatalf("the terminal id is not in the answer: ok=%v %+v", ok, result)
	}
}

// Every operation that refuses a token of the deployment host once the tenant
// has members is refused before an approval is spent on it. A new guard that
// is missing from the list fails here.
func TestHostTokenGuardedOperationsListEveryGuard(t *testing.T) {
	listed := map[string]bool{}
	for _, what := range hostTokenGuarded {
		listed[what] = true
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	call := regexp.MustCompile(`refuseHostTokenOnClaimedTenant\(ctx, tenantID, "([^"]+)"`)
	found := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file) // #nosec G304 -- this package's own source files (CWE-22)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range call.FindAllStringSubmatch(string(source), -1) {
			found++
			if !listed[m[1]] {
				t.Errorf("%s guards %q, which hostTokenGuarded does not list", file, m[1])
			}
		}
	}
	if found != len(hostTokenGuarded) {
		t.Errorf("%d guards in the handlers, %d operations listed", found, len(hostTokenGuarded))
	}
	routes := map[string]bool{}
	for _, rt := range typedFactsAPI().routes() {
		routes[rt.opID] = true
	}
	for operation := range hostTokenGuarded {
		if !routes[operation] {
			t.Errorf("%s is no operation", operation)
		}
	}
}
