// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"
)

// TestN0241MigrationGrantRevalidated proves a staged migration grant is held
// when its subject is oversized or it names an environment the project lacks.
func TestN0241MigrationGrantRevalidated(t *testing.T) {
	known := map[string]bool{"dev": true, "prod": true}
	if !migrationGrantValid("alice", []string{"dev"}, known) {
		t.Fatal("a valid grant was held")
	}
	if migrationGrantValid("alice", []string{"staging"}, known) {
		t.Fatal("a grant for a missing environment was applied")
	}
	if migrationGrantValid(strings.Repeat("a", 257), []string{"dev"}, known) {
		t.Fatal("an oversized subject was applied")
	}
	if migrationGrantValid("  ", nil, known) {
		t.Fatal("an empty subject was applied")
	}
}
