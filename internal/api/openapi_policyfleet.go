// SPDX-License-Identifier: BUSL-1.1

package api

// The wire shapes of the central policy routes (see policyfleet.go).
func policyFleetSchemas() map[string]*Schema {
	str := func() *Schema { return &Schema{Type: "string"} }
	stamp := func() *Schema { return &Schema{Type: "string", Format: "date-time"} }
	num := func() *Schema { return &Schema{Type: "integer"} }
	yes := func() *Schema { return &Schema{Type: "boolean"} }
	words := func() *Schema { return &Schema{Type: "array", Items: str()} }
	list := func(name string) *Schema { return &Schema{Type: "array", Items: ref(name)} }
	page := func(name string) *Schema { return object(map[string]*Schema{"items": list(name)}, "items") }
	choice := func(values ...string) *Schema { return &Schema{Type: "string", Enum: values} }
	stages := func() *Schema { return &Schema{Type: "array", Items: words()} }
	kinds := func() *Schema {
		return &Schema{Type: "array", Items: choice("profiles", "policy", "issuers", "deployment_targets", "notification_channels",
			"report_schedules", "members", "owners", "agent_roles", "secret_projects")}
	}
	action := func() *Schema { return choice("none", "follow", "take_back", "hold") }
	secret := func() *Schema { return &Schema{Type: "string", Format: "password"} }
	card := map[string]*Schema{"format": str(), "enrollment_id": str(), "center": str(), "site_fingerprint": str(), "fingerprint": str(), "public_jwks": {Type: "object"}}
	keep := map[string]*Schema{"kind": str(), "key": str(), "accountable_owner": str(), "reason": str(), "compensating_control": str(), "ends_at": stamp()}
	exemptionRequest := map[string]*Schema{"center_id": str()}
	for name, schema := range keep {
		exemptionRequest[name] = schema
	}
	return map[string]*Schema{
		"PolicyRef":  object(map[string]*Schema{"kind": str(), "key": str()}, "kind", "key"),
		"PolicyItem": object(map[string]*Schema{"kind": str(), "key": str(), "outcome": str(), "error": str()}, "kind", "key", "outcome"),
		"PolicyRelease": object(map[string]*Schema{
			"id": str(), "number": num(), "name": str(), "description": str(), "state": choice("draft", "published"), "created_by": str(),
			"created_at": stamp(), "approved_by": str(), "approved_at": stamp(), "kinds": kinds(), "digest": str(), "change_set": ref("ChangeSet"),
		}, "id", "number", "name", "state", "created_by", "created_at", "kinds", "digest", "change_set"),
		"PolicyReleaseList":  page("PolicyRelease"),
		"PolicyReleaseDraft": object(map[string]*Schema{"name": str(), "description": str(), "change_set": ref("ChangeSet")}, "name", "change_set"),
		"PolicyReason":       object(map[string]*Schema{"reason": str()}, "reason"),
		"PolicyEnrollRequest": object(map[string]*Schema{"installation_id": str(), "center": str(), "reader": str()},
			"installation_id", "center"),
		"PolicyCenterCard": object(card, "format", "enrollment_id", "center", "site_fingerprint", "fingerprint", "public_jwks"),
		"PolicyReportedExemption": object(map[string]*Schema{
			"id": str(), "object": ref("PolicyRef"), "accountable_owner": str(), "reason": str(), "compensating_control": str(),
			"ends_at": stamp(), "closed": yes(), "expired": yes(),
		}, "id", "object", "accountable_owner", "reason", "compensating_control", "ends_at", "closed", "expired"),
		"PolicySite": object(map[string]*Schema{
			"id": str(), "name": str(), "reader": str(), "enrolled_at": stamp(), "asked_release": num(), "asked_action": action(),
			"follows": num(), "state": str(), "why": str(), "kinds": kinds(), "heard_at": stamp(), "drift": list("PolicyRef"),
			"exemptions": list("PolicyReportedExemption"), "failed_objects": list("PolicyItem"),
		}, "id", "name", "enrolled_at", "asked_action", "follows", "state", "kinds", "drift", "exemptions", "failed_objects"),
		"PolicySiteList": page("PolicySite"),
		"PolicySigned":   object(map[string]*Schema{"format": str(), "signed": str()}, "format", "signed"),
		"PolicyReceived": object(map[string]*Schema{"received": yes()}, "received"),
		"PolicyLeftOut": object(map[string]*Schema{"site_id": str(), "reason": str(), "decided_by": str(), "at": stamp()},
			"site_id", "reason", "decided_by", "at"),
		"PolicyRollout": object(map[string]*Schema{
			"id": str(), "release_id": str(), "stages": stages(), "open_stages": num(),
			"state": choice("running", "paused", "halted", "completed", "taken_back"), "why": str(), "started_by": str(),
			"started_at": stamp(), "left_out": list("PolicyLeftOut"), "taken_back": words(),
		}, "id", "release_id", "stages", "open_stages", "state", "started_by", "started_at"),
		"PolicyRolloutList":    page("PolicyRollout"),
		"PolicyRolloutRequest": object(map[string]*Schema{"release_id": str(), "stages": stages()}, "release_id", "stages"),
		"PolicyTakeBack":       object(map[string]*Schema{"sites": words(), "reason": str()}, "reason"),
		"PolicyNotRestored": object(map[string]*Schema{"kind": str(), "key": str(), "object_id": str(), "reason": str()},
			"kind", "key", "reason"),
		"PolicyCenter": object(map[string]*Schema{
			"id": str(), "name": str(), "key_fingerprint": str(), "kinds": kinds(), "url": str(), "agreed_by": str(),
			"accepted_at": stamp(), "ended_at": stamp(), "offer_action": action(), "offer_release": num(), "offer_name": str(),
			"created_by": str(), "approved_by": str(), "offer_kinds": kinds(), "state": str(), "why": str(), "follows": num(),
			"follows_name": str(), "items": list("PolicyItem"), "drift": list("PolicyRef"), "drift_checked_at": stamp(),
			"last_error": str(), "not_restored": list("PolicyNotRestored"),
		}, "id", "name", "key_fingerprint", "kinds", "agreed_by", "accepted_at", "offer_action", "offer_kinds", "state", "follows",
			"items", "drift", "not_restored"),
		"PolicyCenterList": page("PolicyCenter"),
		"PolicyAcceptRequest": object(map[string]*Schema{
			"card": ref("PolicyCenterCard"), "fingerprint": str(), "kinds": kinds(), "url": str(), "token": secret(), "ca_pem": str(),
			"private_egress_cidrs": words(),
		}, "card", "fingerprint", "kinds"),
		"PolicyKinds":          object(map[string]*Schema{"kinds": kinds()}, "kinds"),
		"PolicyPreviewRequest": object(map[string]*Schema{"keep": list("PolicyRef"), "put_back": list("PolicyRef")}),
		"PolicyConflict":       object(map[string]*Schema{"kind": str(), "key": str(), "why": str()}, "kind", "key", "why"),
		"PolicyPreview": object(map[string]*Schema{
			"action": action(), "release_id": str(), "release_number": num(), "release_name": str(), "plan": ref("ChangePlan"),
			"conflicts": list("PolicyConflict"), "exempted": list("PolicyRef"), "not_restored": list("PolicyNotRestored"),
			"policy_module": str(), "try": ref("PolicyTry"), "try_note": str(),
		}, "action", "release_id", "release_number", "release_name", "plan", "conflicts", "exempted", "not_restored"),
		"PolicyKeep": object(keep, "kind", "key"),
		"PolicyApplyRequest": object(map[string]*Schema{"plan_digest": str(), "keep": list("PolicyKeep"), "put_back": list("PolicyRef")},
			"plan_digest"),
		"PolicyExemption": object(map[string]*Schema{
			"id": str(), "center_id": str(), "object": ref("PolicyRef"), "accountable_owner": str(), "reason": str(),
			"compensating_control": str(), "ends_at": stamp(), "granted_by": str(), "granted_at": stamp(), "closed_by": str(),
			"closed_at": stamp(), "closure_evidence": str(), "expiry_told": yes(),
		}, "id", "center_id", "object", "accountable_owner", "reason", "compensating_control", "ends_at", "granted_by", "granted_at"),
		"PolicyExemptionList":    page("PolicyExemption"),
		"PolicyExemptionRequest": object(exemptionRequest, "center_id", "kind", "key", "accountable_owner", "reason", "compensating_control", "ends_at"),
		"PolicyClose":            object(map[string]*Schema{"evidence": str()}, "evidence"),
	}
}
