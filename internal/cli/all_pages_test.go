// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// --all asks for the largest page that a list allows. A size above it is refused, and one
// below it spends the tenant's requests of a minute on a large estate.
func TestLargestPageFollowsTheContract(t *testing.T) {
	raw, err := os.ReadFile("../api/testdata/openapi.golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]struct {
			Get struct {
				Parameters []struct{ Name, Description string }
			}
		}
	}
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, command := range Commands() {
		if !command.paged() {
			continue
		}
		for _, parameter := range spec.Paths[command.Path].Get.Parameters {
			if parameter.Name != "limit" {
				continue
			}
			checked++
			want := "100"
			if strings.Contains(parameter.Description, "1-1000") {
				want = "1000"
			}
			if got := largestPage(command.Path); got != want {
				t.Errorf("%s: --all asks for %s rows a page, and the contract says %q", command.Path, got, parameter.Description)
			}
		}
	}
	if checked < 20 {
		t.Fatalf("checked only %d lists", checked)
	}
}
