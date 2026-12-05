// SPDX-License-Identifier: BUSL-1.1

package api

import "trstctl.com/trstctl/internal/api"

// schemas declares the agreement surface's contract.
//
// `configured` and `replay_watermark` are REQUIRED rather than optional, which
// is a deliberate contract decision. Both are the fields that qualify every
// count beside them, and an optional field is one a client may omit and a reader
// may not notice is missing — leaving "0 open witnesses" to be read as agreement
// when it is silence.
func schemas() map[string]*api.Schema {
	return map[string]*api.Schema{
		"AuthorityAgreementReport": api.ObjectSchema(map[string]*api.Schema{
			"authorities":               api.ArraySchema(api.SchemaRef("AuthorityAgreement")),
			"open_witnesses":            api.IntegerSchema(),
			"replay_watermark":          api.IntegerSchema(),
			"median_resolution_seconds": api.IntegerSchema(),
			"resolved_in_window":        api.IntegerSchema(),
			"configured":                api.BooleanSchema(),
			"collecting":                api.BooleanSchema(),
			"detail":                    api.StringSchema(),
			"guidance":                  api.StringSchema(),
		}, "authorities", "open_witnesses", "replay_watermark", "configured", "collecting", "detail", "guidance"),
		"AuthorityAgreement": api.ObjectSchema(map[string]*api.Schema{
			"authority_id":    api.StringSchema(),
			"witnesses":       api.ArraySchema(api.SchemaRef("AuthorityWitnessClassCount")),
			"total":           api.IntegerSchema(),
			"last_witness_at": api.StringSchema(),
		}, "authority_id", "witnesses", "total"),
		"ReconcileQuarantineRecord": api.ObjectSchema(map[string]*api.Schema{
			"tenant_id":           api.StringSchema(),
			"authority_id":        api.StringSchema(),
			"witness_id":          api.StringSchema(),
			"reason":              api.StringSchema(),
			"state":               api.StringSchema(),
			"open":                api.BooleanSchema(),
			"entered_at":          api.IntegerSchema(),
			"witness_authorities": api.ArraySchema(api.StringSchema()),
		}, "tenant_id", "authority_id", "witness_id", "state", "open", "entered_at"),
		"ReconcileQuarantineList": api.ObjectSchema(map[string]*api.Schema{
			"quarantines":         api.ArraySchema(api.SchemaRef("ReconcileQuarantineRecord")),
			"override_configured": api.BooleanSchema(),
		}, "quarantines", "override_configured"),
		// The signature covers the canonical JSON of every field except
		// algorithm, public_key_der and signature; the public key must be the
		// one configured under key_id. Byte fields are base64.
		"ReconcileQuarantineOverride": api.ObjectSchema(map[string]*api.Schema{
			"tenant_id":           api.StringSchema(),
			"authority_id":        api.StringSchema(),
			"witness_id":          api.StringSchema(),
			"justification_ref":   api.StringSchema(),
			"operator_id":         api.StringSchema(),
			"key_id":              api.StringSchema(),
			"algorithm":           api.StringSchema(),
			"public_key_der":      api.StringSchema(),
			"signature":           api.StringSchema(),
			"signed_at":           api.IntegerSchema(),
			"release_reason_text": api.StringSchema(),
		}, "tenant_id", "authority_id", "witness_id", "justification_ref", "operator_id", "key_id", "algorithm", "public_key_der", "signature", "signed_at", "release_reason_text"),
		"ReconcileQuarantineRelease": api.ObjectSchema(map[string]*api.Schema{
			"released": api.BooleanSchema(),
			"record":   api.SchemaRef("ReconcileQuarantineRecord"),
		}, "released", "record"),
		"AuthorityWitnessClassCount": api.ObjectSchema(map[string]*api.Schema{
			"class": api.StringSchema(),
			"count": api.IntegerSchema(),
		}, "class", "count"),
	}
}
