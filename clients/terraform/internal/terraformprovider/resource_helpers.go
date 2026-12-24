// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/hashicorp/go-uuid"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func requiredString(v types.String, name string) (string, error) {
	if v.IsNull() || v.IsUnknown() || strings.TrimSpace(v.ValueString()) == "" {
		return "", fmt.Errorf("%s is required", name)
	}
	return v.ValueString(), nil
}

func optionalString(v types.String) string {
	if v.IsNull() || v.IsUnknown() {
		return ""
	}
	return v.ValueString()
}

func idempotencySeed(v types.String, parts ...string) string {
	if seed := strings.TrimSpace(optionalString(v)); seed != "" {
		return seed
	}
	return stableIdempotencyKey(append([]string{"seed"}, parts...)...)
}

// createIdempotencySeed is the seed for a create. A seed the user set is kept;
// otherwise it is drawn fresh per resource instance, so replacing, tainting or
// re-creating a resource is a new command instead of a replay of the old
// certificate or secret within the server's idempotency retention (N0084).
func createIdempotencySeed(v types.String) (string, error) {
	if seed := strings.TrimSpace(optionalString(v)); seed != "" {
		return seed, nil
	}
	id, err := uuid.GenerateUUID()
	if err != nil {
		return "", fmt.Errorf("draw idempotency seed: %w", err)
	}
	return "tf-seed-" + id, nil
}

func parseRawJSON(s string) (json.RawMessage, error) {
	raw := json.RawMessage(strings.TrimSpace(s))
	if len(raw) == 0 {
		return nil, fmt.Errorf("JSON body is required")
	}
	if !json.Valid(raw) {
		return nil, fmt.Errorf("value must be valid JSON")
	}
	return raw, nil
}

func maybeNotFound(err error) bool {
	apiErr, ok := err.(*Error)
	return ok && apiErr.StatusCode == 404 && !apiErr.RouteMissing
}

// nullIfEmpty keeps an attribute the server returns empty as null, so a
// configuration that leaves it out shows no difference.
func nullIfEmpty(s string) types.String {
	if s == "" {
		return types.StringNull()
	}
	return types.StringValue(s)
}

// newCallKey is the idempotency key for one call that has no stable identity
// of its own. It is drawn once per call, so a repeated attempt and waiting for an
// approval use the same key, and the next apply uses another: a key made from the
// values alone would answer a repair of drift with the result of an earlier one.
func newCallKey(parts ...string) (string, error) {
	seed, err := createIdempotencySeed(types.StringNull())
	if err != nil {
		return "", err
	}
	return stableIdempotencyKey(append([]string{seed}, parts...)...), nil
}

// diagList is the diagnostics a framework conversion returns.
type diagList = diag.Diagnostics

// isUUID reports whether s has the 8-4-4-4-12 hexadecimal shape of an id.
func isUUID(s string) bool {
	_, err := uuid.ParseUUID(s)
	return err == nil
}
