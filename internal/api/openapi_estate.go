// SPDX-License-Identifier: BUSL-1.1

package api

// The wire shapes of the estate routes (see estate.go).
func estateSchemas() map[string]*Schema {
	str := func() *Schema { return &Schema{Type: "string"} }
	stamp := func() *Schema { return &Schema{Type: "string", Format: "date-time"} }
	num := func() *Schema { return &Schema{Type: "integer"} }
	yes := func() *Schema { return &Schema{Type: "boolean"} }
	words := func() *Schema { return &Schema{Type: "array", Items: str()} }
	list := func(name string) *Schema { return &Schema{Type: "array", Items: ref(name)} }
	page := func(name string) *Schema {
		return object(map[string]*Schema{"items": list(name), "next_cursor": str()}, "items")
	}
	free := func() *Schema { return &Schema{Type: "object"} }
	return map[string]*Schema{
		"EstateCard": object(map[string]*Schema{
			"format": str(), "share_id": str(), "center": str(), "data": words(), "expires_at": stamp(), "fingerprint": str(), "public_jwks": free(),
		}, "format", "share_id", "center", "data", "expires_at", "public_jwks"),
		"EstateShareRequest": object(map[string]*Schema{
			"center": str(), "reader": str(), "data": words(), "expires_at": stamp(),
		}, "center", "reader", "data", "expires_at"),
		"EstateShare": object(map[string]*Schema{
			"id": str(), "center": str(), "reader": str(), "data": words(), "expires_at": stamp(),
			"created_at": stamp(), "ended_at": stamp(), "active": yes(), "card": ref("EstateCard"), "key_fingerprint": str(),
			"current_key_fingerprint": str(), "agreed_by": str(), "fetches": num(), "last_fetch": ref("EstateFetch"),
			"needs_confirmation": yes(), "why": str(),
		}, "id", "center", "reader", "data", "expires_at", "created_at", "active", "fetches", "needs_confirmation"),
		"EstateFetch": object(map[string]*Schema{"reader": str(), "first_at": stamp(), "last_at": stamp(), "count": num(), "entries": num(),
			"parts": {Type: "object", AdditionalProperties: num()}, "digest": str()},
			"reader", "first_at", "last_at", "count", "entries", "parts", "digest"),
		"EstateFetchList":          page("EstateFetch"),
		"EstateShareList":          page("EstateShare"),
		"EstateBundle":             object(map[string]*Schema{"format": str(), "signed": str(), "body": str(), "key_fingerprint": str()}, "format", "signed", "body"),
		"EstateCardPreviewRequest": object(map[string]*Schema{"card": ref("EstateCard")}, "card"),
		"EstateEarlier":            object(map[string]*Schema{"name": str(), "key_fingerprint": str(), "removed": yes()}, "name", "key_fingerprint", "removed"),
		"EstateCardPreview": object(map[string]*Schema{"center": str(), "data": words(), "expires_at": stamp(), "key_fingerprint": str(),
			"earlier": list("EstateEarlier")}, "center", "data", "expires_at", "key_fingerprint", "earlier"),
		"EstateUpload": object(map[string]*Schema{"state": {Type: "string", Enum: []string{"queued", "working", "done", "failed", "held"}}, "source": str(),
			"received_at": stamp(), "data_taken_at": stamp(), "entries": num(), "to_record": num(), "recorded": num(), "added": num(),
			"changed": num(), "removed": num(), "unchanged": yes(), "error": str()},
			"state", "source", "received_at", "data_taken_at", "entries", "to_record", "recorded", "added", "changed", "removed", "unchanged"),
		"EstateInstallationRequest": object(map[string]*Schema{
			"name": str(), "business_unit": str(), "card": ref("EstateCard"), "url": str(), "token": {Type: "string", Format: "password"},
			"interval_minutes": num(), "ca_pem": str(), "private_egress_cidrs": words(), "fingerprint": str(),
		}, "name", "business_unit", "card", "fingerprint"),
		"EstateInstallationScheduleRequest": object(map[string]*Schema{"enabled": yes()}, "enabled"),
		"EstateInstallation": object(map[string]*Schema{"schedule_enabled": yes(),
			"id": str(), "name": str(), "business_unit": str(), "method": {Type: "string", Enum: []string{"network", "file"}},
			"url": str(), "share_id": str(), "key_fingerprint": str(), "import": ref("EstateUpload"), "registered_at": stamp(), "removed_at": stamp(), "data_taken_at": stamp(), "received_at": stamp(),
			"age_seconds": num(), "stale": yes(), "items": num(), "missing": words(), "why": str(),
			"last_attempt_at": stamp(), "last_error": str(), "next_collect_at": stamp(),
		}, "id", "name", "business_unit", "method", "share_id", "key_fingerprint", "registered_at", "stale", "items", "missing", "why"),
		"EstateInstallationList": page("EstateInstallation"),
		"EstateImport": object(map[string]*Schema{"installation_id": str(), "data_taken_at": stamp(), "state": str()},
			"installation_id", "data_taken_at", "state"),
		"EstateCounts": object(map[string]*Schema{
			"items": num(), "certificates": num(), "keys": num(), "at_risk": num(), "quantum_vulnerable": num(), "unknown_algorithm": num(), "conflicts": num(),
		}, "items", "certificates", "keys", "at_risk", "quantum_vulnerable", "unknown_algorithm", "conflicts"),
		"EstateGroup": object(map[string]*Schema{"value": str(), "items": num(), "at_risk": num(), "quantum_vulnerable": num()},
			"value", "items", "at_risk", "quantum_vulnerable"),
		"EstatePicture": object(map[string]*Schema{
			"view": str(), "risk": yes(), "total": ref("EstateCounts"), "groups": list("EstateGroup"), "truncated": yes(),
			"installations": list("EstateInstallation"), "not_covered": words(),
		}, "view", "risk", "total", "groups", "truncated", "installations", "not_covered"),
		"EstatePlace": object(map[string]*Schema{
			"installation_id": str(), "installation": str(), "locations": words(), "observed_at": stamp(), "data_taken_at": stamp(), "evidence": str(),
		}, "installation_id", "installation", "locations", "data_taken_at", "evidence"),
		"EstateItem": object(map[string]*Schema{
			"identity": str(), "class": str(), "name": str(), "algorithm": str(), "key_bits": num(), "issuer": str(), "subject": str(),
			"not_after": stamp(), "owner": str(), "application": str(), "business_unit": str(), "strength": str(),
			"quantum_vulnerable": yes(), "out_of_policy": yes(), "at_risk": yes(), "migration_target": str(),
			"places": list("EstatePlace"), "conflicts": words(),
		}, "identity", "class", "name", "quantum_vulnerable", "out_of_policy", "at_risk", "places", "conflicts"),
		"EstateItemList": page("EstateItem"),
		"EstateConflictValue": object(map[string]*Schema{"value": str(), "installation_id": str(), "installation": str(), "observed_at": stamp()},
			"value", "installation_id", "installation"),
		"EstateDecision": object(map[string]*Schema{"value": str(), "reason": str(), "by": str(), "at": stamp()}, "value", "reason", "by", "at"),
		"EstateConflict": object(map[string]*Schema{
			"identity": str(), "attribute": str(), "name": str(), "values": list("EstateConflictValue"), "open": yes(), "decision": ref("EstateDecision"),
		}, "identity", "attribute", "values", "open"),
		"EstateConflictList":    page("EstateConflict"),
		"EstateDecisionRequest": object(map[string]*Schema{"identity": str(), "attribute": str(), "value": str(), "reason": str()}, "identity", "attribute", "value", "reason"),
		"EstatePoint": object(map[string]*Schema{"at": stamp(), "items": num(), "at_risk": num(), "quantum_vulnerable": num(), "unknown_algorithm": num(), "installations": num()},
			"at", "items", "at_risk", "quantum_vulnerable", "unknown_algorithm", "installations"),
		"EstateProgress":        object(map[string]*Schema{"points": list("EstatePoint")}, "points"),
		"EstateExport":          object(map[string]*Schema{"format": str(), "cyclonedx": free(), "csv": str()}, "format"),
		"EstateEvidencePackage": object(map[string]*Schema{"format": str(), "signed": str(), "table": str()}, "format", "signed", "table"),
		"EstateViewerRequest":   object(map[string]*Schema{"subject": str(), "business_units": words()}, "subject", "business_units"),
		"EstateViewer":          object(map[string]*Schema{"subject": str(), "business_units": words()}, "subject", "business_units"),
		"EstateViewerList":      page("EstateViewer"),
	}
}
