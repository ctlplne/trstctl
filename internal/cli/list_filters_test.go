// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cli"
)

// A command that takes fewer filters than its route hides rows: `agents list` showed
// twenty agents of an estate of thousands and had no way to the others, and a member's
// effective access could not be read at all, because the secret it is asked for was missing.
func TestCommandsTakeTheFiltersOfTheirRoutes(t *testing.T) {
	raw, err := os.ReadFile("../api/testdata/openapi.golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]json.RawMessage
	}
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	// Two parameters shape the signed export, which has its own command.
	exportOnly := map[string][]string{"audit events": {"format", "anchor_log_from"}}
	compared := 0
	for _, command := range cli.Commands() {
		var operation struct {
			Parameters []struct {
				Name, In string
				Required bool
			}
		}
		if route, served := spec.Paths[command.Path][strings.ToLower(command.Method)]; !served {
			continue
		} else if err := json.Unmarshal(route, &operation); err != nil {
			t.Fatal(err)
		}
		name := strings.Join(command.Name, " ")
		for _, parameter := range operation.Parameters {
			if parameter.In != "query" || slices.Contains(exportOnly[name], parameter.Name) {
				continue
			}
			compared++
			if !slices.Contains(command.Query, parameter.Name) {
				t.Errorf("trstctl-cli %s has no --%s, which %s %s takes", name, parameter.Name, command.Method, command.Path)
			}
			if parameter.Required && !slices.Contains(command.RequiredQuery, parameter.Name) {
				t.Errorf("trstctl-cli %s does not ask for --%s, without which %s %s refuses", name, parameter.Name, command.Method, command.Path)
			}
		}
	}
	if compared < 100 {
		t.Fatalf("compared only %d filters; the test lost track of the commands or the contract", compared)
	}
}

// The first page of a list looks like the whole list, and a script that counts its rows
// counts twenty of thousands.
func TestListReadsEveryPage(t *testing.T) {
	pages := map[string]string{
		"":      `{"items":[{"id":"1"},{"id":"2"}],"summary":{"total":5},"next_cursor":"two"}`,
		"two":   `{"items":[{"id":"3"},{"id":"4"}],"next_cursor":"three"}`,
		"three": `{"items":[{"id":"5"}],"next_cursor":""}`,
	}
	var asked []string
	broken := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.RawQuery)
		cursor := r.URL.Query().Get("cursor")
		if broken && cursor == "three" {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"detail":"slow down"}`)
			return
		}
		_, _ = io.WriteString(w, pages[cursor])
	}))
	t.Cleanup(srv.Close)
	env := cli.Env{Server: srv.URL, HTTPClient: srv.Client(), Token: "t"}

	code, stdout, stderr := run(t, []string{"identities", "list"}, env, "")
	if code != 0 || strings.Count(stdout, `"id"`) != 2 || !strings.Contains(stderr, "--all") || !strings.Contains(stderr, "--cursor two") {
		t.Fatalf("one page: exit %d, %q, stderr %q", code, stdout, stderr)
	}
	if _, _, stderr = run(t, []string{"identities", "list", "--limit", "2"}, env, ""); stderr != "" {
		t.Fatalf("who asks for two rows is told %q", stderr)
	}

	asked = nil
	code, stdout, stderr = run(t, []string{"identities", "list", "--q", "web", "--all"}, env, "")
	var whole struct {
		Items      []struct{ ID string }
		Summary    struct{ Total int }
		NextCursor string `json:"next_cursor"`
	}
	if err := json.Unmarshal([]byte(stdout), &whole); err != nil || code != 0 || stderr != "" || len(whole.Items) != 5 || whole.Items[4].ID != "5" ||
		whole.Summary.Total != 5 || whole.NextCursor != "" {
		t.Fatalf("every page: exit %d, %s, stderr %q, %v", code, stdout, stderr, err)
	}
	if want := []string{"limit=1000&q=web", "cursor=two&limit=1000&q=web", "cursor=three&limit=1000&q=web"}; !slices.Equal(asked, want) {
		t.Fatalf("asked for %q, want %q", asked, want)
	}

	// A page that the server refuses ends the command as a failure, never as a shorter list.
	broken = true
	if code, stdout, stderr = run(t, []string{"identities", "list", "--all"}, env, ""); code != 1 || strings.Contains(stdout, `"id"`) || !strings.Contains(stderr, "status 429") {
		t.Fatalf("a refused page: exit %d, %q, stderr %q", code, stdout, stderr)
	}
}
