// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/config"
)

// shapeRefusal is how the server words a body it cannot use as sent: a field it needs, does not
// know or cannot read. A refusal of a placeholder's value is not one.
var shapeRefusal = regexp.MustCompile(`(?i)\b(is|are) required|required field|unknown field|cannot unmarshal|is missing|must be a positive|name at least one|needs at least`)

// A header that the command line sets from its own flags, or a thing that the installation must
// hold first, is no part of the body.
var headerRefusal = regexp.MustCompile(`X-Tenant-ID is required|write binding is required`)

var uuidPlaceholder = regexp.MustCompile(`<[a-z_ ]+ UUID>`)

var examplePathParameter = regexp.MustCompile(`\{[a-z_]+\}`)

// Every example body that the command line prints is sent to the served operation it belongs to,
// which must not answer that the body lacks something.
func TestEveryPrintedExampleBodyIsAccepted(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, func(d *Deps) { d.EnableSecretsAPI = true })
	registerServedTenant(t, h, "Example bodies")
	token := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "examples", []string{"*"})
	sent := 0
	for _, command := range cli.Commands() {
		body, ok := cli.ExampleBody(command)
		if !ok || strings.HasPrefix(command.Path, "/provider/") {
			continue
		}
		var value map[string]any
		// A person fills the placeholders in; an ID and a digest need their shape.
		filled := uuidPlaceholder.ReplaceAllString(strings.ReplaceAll(body, "<plan_digest>", strings.Repeat("0", 64)), "11111111-1111-4111-8111-111111111111")
		if err := json.Unmarshal([]byte(filled), &value); err != nil {
			t.Errorf("%s prints an example that is not JSON: %v", strings.Join(command.Name, " "), err)
			continue
		}
		path := command.Path
		if strings.Contains(path, "/notifications/{id}") {
			path = strings.ReplaceAll(path, "{id}", "1")
		}
		path = examplePathParameter.ReplaceAllString(strings.ReplaceAll(path, "{version}", "1"), "11111111-1111-4111-8111-111111111111")
		sent++
		status, answer := secretsReq(t, h, command.Method, path, token, value)
		if slices.Contains([]int{http.StatusBadRequest, http.StatusUnprocessableEntity}, status) && shapeRefusal.Match(answer) && !headerRefusal.Match(answer) {
			t.Errorf("trstctl-cli %s: the printed example %s is answered %d %s", strings.Join(command.Name, " "), body, status, answer)
		}
	}
	if sent < 300 {
		t.Fatalf("only %d example bodies were sent", sent)
	}
}
