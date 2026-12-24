// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"bytes"
	"context"
	"encoding/json"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// canonicalJSON re-encodes JSON with sorted keys and no space, so two texts
// that mean the same compare equal. Numbers keep their written form.
func canonicalJSON(raw []byte) string {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return string(raw)
	}
	out, err := json.Marshal(v)
	if err != nil {
		return string(raw)
	}
	return string(out)
}

func sameJSON(a, b []byte) bool {
	return canonicalJSON(a) == canonicalJSON(b)
}

func compactJSON(raw []byte) string {
	return canonicalJSON(raw)
}

func specDigest(spec []byte) string {
	return sha256Hex([]byte(canonicalJSON(spec)))
}

// digestValue is the digest as private state holds it, which must be JSON.
func digestValue(spec []byte) []byte {
	out, _ := json.Marshal(specDigest(spec))
	return out
}

// specUnchanged reports whether the active spec is still the one this state
// describes: the same JSON as the state, or the same digest the last apply
// stored.
func specUnchanged(state types.String, storedDigest []byte, active []byte) bool {
	if !state.IsNull() && !state.IsUnknown() && sameJSON([]byte(state.ValueString()), active) {
		return true
	}
	return len(storedDigest) > 0 && string(storedDigest) == string(digestValue(active))
}

type equivalentJSON struct{}

// keepEquivalentJSON leaves a spec that only differs in spacing or key order
// out of the plan.
func keepEquivalentJSON() planmodifier.String {
	return equivalentJSON{}
}

func (equivalentJSON) Description(context.Context) string {
	return "Ignores differences in spacing and key order."
}

func (m equivalentJSON) MarkdownDescription(ctx context.Context) string { return m.Description(ctx) }

func (equivalentJSON) PlanModifyString(_ context.Context, req planmodifier.StringRequest, resp *planmodifier.StringResponse) {
	if req.StateValue.IsNull() || req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if sameJSON([]byte(req.StateValue.ValueString()), []byte(req.ConfigValue.ValueString())) {
		resp.PlanValue = req.StateValue
	}
}
