// SPDX-License-Identifier: BUSL-1.1

package api

import "slices"

// The wire shapes of the forest migration routes (see adcsforests.go).
func adcsForestSchemas() map[string]*Schema {
	str := func() *Schema { return &Schema{Type: "string"} }
	stamp := func() *Schema { return &Schema{Type: "string", Format: "date-time"} }
	num := func() *Schema { return &Schema{Type: "integer"} }
	yes := func() *Schema { return &Schema{Type: "boolean"} }
	words := func() *Schema { return &Schema{Type: "array", Items: str()} }
	list := func(name string) *Schema { return &Schema{Type: "array", Items: ref(name)} }
	page := func(name string) *Schema {
		return object(map[string]*Schema{"items": list(name), "next_cursor": str()}, "items")
	}
	group := func() map[string]*Schema {
		return map[string]*Schema{"id": str(), "name": str(), "forest_id": str(), "ca_config": str(),
			"issuer_source": str(), "issuer_id": str(), "profile_name": str(), "owner_id": str(), "approver": str(),
			"connector": str(), "host_profile": str(), "confirm_found_sites": yes(), "wave": num(),
			"verify_addresses": {Type: "object", AdditionalProperties: str()}}
	}
	groupView := func(more map[string]*Schema) *Schema {
		fields := group()
		for name, schema := range map[string]*Schema{"forest": str(), "reach": ref("ADCSReach"), "state": str(), "why": str(),
			"decided_by": str(), "decided_at": stamp(), "reason": str(), "digest": str(), "to_move": list("ADCSSite"),
			"cannot_move": list("ADCSSite"), "moved": list("ADCSSite"), "unplaced": num(), "held": num()} {
			fields[name] = schema
		}
		for name, schema := range more {
			fields[name] = schema
		}
		required := []string{"id", "name", "forest_id", "ca_config", "approver", "wave", "forest", "reach", "state", "digest", "to_move", "cannot_move", "moved", "unplaced"}
		for name := range more {
			if name != "plan_note" && name != "shared_names" {
				required = append(required, name)
			}
		}
		slices.Sort(required)
		return object(fields, required...)
	}
	return map[string]*Schema{
		"ADCSReach": object(map[string]*Schema{"known": yes(), "since": stamp(), "as_of": stamp(), "why": str()}, "known"),
		"ADCSForestRequest": object(map[string]*Schema{"name": str(), "dns_name": str(), "source_id": str(), "ca_configs": words()},
			"name", "dns_name", "source_id", "ca_configs"),
		"ADCSTrust":                 object(map[string]*Schema{"partner": str(), "direction": str(), "kind": str(), "forest": str()}, "partner", "direction", "kind"),
		"ADCSForestScheduleRequest": object(map[string]*Schema{"enabled": yes()}, "enabled"),
		"ADCSForest": object(map[string]*Schema{"schedule_enabled": yes(), "id": str(), "name": str(), "dns_name": str(), "source_id": str(), "relay_id": str(),
			"ca_configs": words(), "reach": ref("ADCSReach"), "reading": yes(), "certificates": num(), "last_read_at": stamp(),
			"trusts": list("ADCSTrust"), "trust_error": str(), "rows_rejected": num()},
			"id", "name", "dns_name", "source_id", "ca_configs", "reach", "reading"),
		"ADCSForestList": page("ADCSForest"),
		"ADCSForestCertificate": object(map[string]*Schema{"domain": str(), "ca_config": str(), "request_id": num(), "serial": str(),
			"template": str(), "enrolled_by": str(), "common_name": str(), "not_after": stamp(), "places": words(), "inventoried": yes()},
			"domain", "ca_config", "request_id", "serial", "not_after", "places", "inventoried"),
		"ADCSForestCertificateList": page("ADCSForestCertificate"),
		"ADCSForestTemplate": object(map[string]*Schema{"name": str(), "display_name": str(), "may_enroll": words(),
			"certificates": num(), "observed_at": stamp()}, "name", "may_enroll", "certificates"),
		"ADCSCount": object(map[string]*Schema{"name": str(), "count": num()}, "name", "count"),
		"ADCSDependency": object(map[string]*Schema{"ca_config": str(), "certificates": num(), "at_known_sites": num(), "unplaced": num(), "moved": num(),
			"templates": list("ADCSForestTemplate"), "enrolled_by": list("ADCSCount"), "applications": list("ADCSCount"), "sites": words(),
			"if_ended_today": words()}, "ca_config", "certificates", "at_known_sites", "unplaced", "moved", "templates", "enrolled_by", "applications", "sites", "if_ended_today"),
		"ADCSDependencies": object(map[string]*Schema{"forest": str(), "reach": ref("ADCSReach"), "authorities": list("ADCSDependency"),
			"trusts": list("ADCSTrust"), "trusts_read_at": stamp(), "trust_error": str()}, "forest", "reach", "authorities", "trusts"),
		"ADCSGroup":  object(group(), "forest_id", "ca_config", "issuer_source", "issuer_id", "approver", "wave"),
		"ADCSWindow": object(map[string]*Schema{"wave": num(), "from": stamp(), "until": stamp()}, "wave", "from", "until"),
		"ADCSProgramRequest": object(map[string]*Schema{"program_id": str(), "name": str(), "groups": list("ADCSGroup"), "windows": list("ADCSWindow")},
			"name", "groups", "windows"),
		"ADCSProgramSummary": object(map[string]*Schema{"id": str(), "name": str(), "created_by": str(), "created_at": stamp(), "groups": num()},
			"id", "name", "created_by", "created_at", "groups"),
		"ADCSProgramList": page("ADCSProgramSummary"),
		"ADCSSite": object(map[string]*Schema{"key": str(), "name": str(), "place": str(), "state": str(), "detail": str(), "move_id": str()},
			"key", "name", "place", "state"),
		"ADCSGroupView": groupView(nil),
		"ADCSProgram": object(map[string]*Schema{"id": str(), "name": str(), "created_by": str(), "created_at": stamp(),
			"windows": list("ADCSWindow"), "groups": list("ADCSGroupView")}, "id", "name", "created_by", "created_at", "windows", "groups"),
		"ADCSPlanSite": object(map[string]*Schema{"key": str(), "name": str(), "place": str(), "movable": yes(), "reason": str()},
			"key", "name", "place", "movable"),
		"ADCSGroupPreview":         groupView(map[string]*Schema{"can_start": yes(), "planned": list("ADCSPlanSite"), "plan_note": str(), "shared_names": words()}),
		"ADCSProgramPreview":       object(map[string]*Schema{"windows": list("ADCSWindow"), "groups": list("ADCSGroupPreview")}, "windows", "groups"),
		"ADCSGroupDecisionRequest": object(map[string]*Schema{"approve": yes(), "reason": str(), "digest": str()}, "approve", "digest"),
		"ADCSGroupResult": object(map[string]*Schema{"group_id": str(), "group": str(), "forest": str(), "started": yes(), "sites": num(), "detail": str()},
			"group_id", "group", "forest", "started", "sites"),
		"ADCSWaveResult":      object(map[string]*Schema{"wave": num(), "groups": list("ADCSGroupResult")}, "wave", "groups"),
		"ADCSRollbackRequest": object(map[string]*Schema{"reason": str()}, "reason"),
		"ADCSCriterion":       object(map[string]*Schema{"name": str(), "met": yes(), "detail": str(), "step": str()}, "name", "met", "detail"),
		"ADCSRemaining": object(map[string]*Schema{"serial": str(), "common_name": str(), "enrolled_by": str(), "not_after": stamp(),
			"places": words(), "accepted_reason": str(), "accepted_by": str()}, "serial", "not_after", "places"),
		"ADCSAuthorityRetirement": object(map[string]*Schema{"forest_id": str(), "forest": str(), "ca_config": str(), "reach": ref("ADCSReach"),
			"criteria": list("ADCSCriterion"), "ready": yes(), "remaining": list("ADCSRemaining"), "retired_at": stamp(), "retired_by": str(),
			"issued_since_retirement": num()}, "forest_id", "forest", "ca_config", "reach", "criteria", "ready", "remaining", "issued_since_retirement"),
		"ADCSRetirement":       object(map[string]*Schema{"authorities": list("ADCSAuthorityRetirement")}, "authorities"),
		"ADCSExceptionRequest": object(map[string]*Schema{"forest_id": str(), "ca_config": str(), "serial": str(), "reason": str()}, "forest_id", "ca_config", "serial", "reason"),
		"ADCSRetireRequest":    object(map[string]*Schema{"forest_id": str(), "ca_config": str()}, "forest_id", "ca_config"),
		"ADCSEvidencePackage":  object(map[string]*Schema{"format": str(), "signed": str(), "table": str()}, "format", "signed", "table"),
	}
}
