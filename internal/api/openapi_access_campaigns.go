// SPDX-License-Identifier: BUSL-1.1

package api

// The wire shapes of the recurring access review routes (see access_campaigns.go).
func accessCampaignSchemas() map[string]*Schema {
	str := func() *Schema { return &Schema{Type: "string"} }
	stamp := func() *Schema { return &Schema{Type: "string", Format: "date-time"} }
	num := func() *Schema { return &Schema{Type: "integer"} }
	yes := func() *Schema { return &Schema{Type: "boolean"} }
	words := func() *Schema { return &Schema{Type: "array", Items: str()} }
	list := func(name string) *Schema { return &Schema{Type: "array", Items: ref(name)} }
	page := func(name string) *Schema { return object(map[string]*Schema{"items": list(name)}, "items") }
	oneOf := func(values ...string) *Schema { return &Schema{Type: "string", Enum: values} }
	kinds := []string{"person", "role", "access_key", "machine", "privileged_account", "secrets_project"}
	definition := func() map[string]*Schema {
		return map[string]*Schema{
			"name": str(), "scope": ref("AccessScope"), "reviewers": list("AccessReviewerRule"), "every_months": num(),
			"window_days": num(), "undecided": oneOf("leave", "withdraw"), "escalate_to": str(), "remind_days": num(),
			"escalate_days": num(), "first_start": stamp(),
		}
	}
	item := func(extra map[string]*Schema) map[string]*Schema {
		out := map[string]*Schema{
			"item_id": str(), "round_id": str(), "access_ref": str(), "kind": {Type: "string", Enum: kinds}, "holder": str(),
			"display_name": str(), "resource": str(), "entitlement": str(), "risk": oneOf("high", "medium", "low"), "facts": words(),
			"last_used_at": stamp(), "since": stamp(), "owner_record": str(), "change": str(), "previous_decision": str(),
			"reviewer": str(), "reviewer_rule": str(), "decision": oneOf("keep", "withdraw", "exception"), "decided_by": str(),
			"on_behalf_of": str(), "decided_at": stamp(), "reason": str(), "by_default": yes(),
			"withdrawal": oneOf("due", "open", "proven"), "withdrawal_detail": str(), "carried_by": str(), "checked_at": stamp(),
			"exception_id": str(),
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	required := []string{"item_id", "round_id", "access_ref", "kind", "display_name", "resource", "entitlement", "risk", "facts", "change", "reviewer_rule"}
	round := func(extra map[string]*Schema) map[string]*Schema {
		out := map[string]*Schema{
			"id": str(), "campaign_id": str(), "number": num(), "state": oneOf("collecting", "open", "closed"), "started_at": stamp(),
			"ends_at": stamp(), "closed_at": stamp(), "closed_by": str(), "counts": ref("AccessRoundCounts"),
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	campaign := definition()
	delete(campaign, "name")
	return map[string]*Schema{
		"AccessScope": object(map[string]*Schema{
			"type": oneOf("organization", "department", "application", "administrators"), "value": str(),
			"kinds": {Type: "array", Items: &Schema{Type: "string", Enum: kinds}},
		}, "type"),
		"AccessReviewerRule": object(map[string]*Schema{
			"kind": oneOf("owner", "manager", "named", "role"), "subjects": words(), "role": str(),
		}, "kind"),
		"AccessCampaignRequest": object(definition(), "name", "scope", "reviewers", "every_months", "escalate_to"),
		"AccessCampaign": object(map[string]*Schema{
			"id": str(), "definition": ref("AccessCampaignRequest"), "requested_by": str(), "created_at": stamp(), "next_start": stamp(),
			"stopped_at": stamp(), "rounds": list("AccessRoundSummary"),
		}, "id", "definition", "requested_by", "created_at"),
		"AccessCampaignList": page("AccessCampaign"),
		"AccessRoundCounts": object(map[string]*Schema{
			"rows": num(), "waiting": num(), "kept": num(), "withdrawn": num(), "excepted": num(), "proven_gone": num(), "still_open": num(),
		}, "rows", "waiting", "kept", "withdrawn", "excepted", "proven_gone", "still_open"),
		"AccessRoundSummary": object(round(nil), "id", "campaign_id", "number", "state", "started_at", "ends_at"),
		"AccessRoundRequest": object(map[string]*Schema{"ends_at": stamp()}),
		"AccessRound": object(round(map[string]*Schema{"campaign_name": str(), "problems": words(), "items": list("AccessItem")}),
			"id", "campaign_id", "number", "state", "started_at", "ends_at", "campaign_name", "problems", "items"),
		"AccessItem": object(item(nil), required...),
		"AccessQueueRow": object(item(map[string]*Schema{"campaign_name": str(), "ends_at": stamp()}),
			append([]string{"campaign_name", "ends_at"}, required...)...),
		"AccessQueue": object(map[string]*Schema{"items": list("AccessQueueRow"), "exceptions": list("AccessException")}, "items", "exceptions"),
		"AccessDecision": object(map[string]*Schema{
			"item_id": str(), "decision": oneOf("keep", "withdraw", "exception"), "reason": str(), "accountable": str(),
			"control": str(), "ends_at": stamp(),
		}, "item_id", "decision"),
		"AccessDecisionsRequest":  object(map[string]*Schema{"decisions": list("AccessDecision")}, "decisions"),
		"AccessRefusedRow":        object(map[string]*Schema{"item_id": str(), "why": str()}, "item_id", "why"),
		"AccessDecisions":         object(map[string]*Schema{"decided": words(), "refused": list("AccessRefusedRow")}, "decided", "refused"),
		"AccessReassignRequest":   object(map[string]*Schema{"item_ids": words(), "reviewer": str(), "reason": str()}, "item_ids", "reviewer", "reason"),
		"AccessWithdrawalRequest": object(map[string]*Schema{"item_id": str()}, "item_id"),
		"AccessRoundResult":       object(map[string]*Schema{"artifact": str(), "result": {Type: "object"}, "signature": str()}, "artifact", "result", "signature"),
		"AccessDelegationRequest": object(map[string]*Schema{
			"reviewer": str(), "delegate": str(), "from": stamp(), "until": stamp(), "reason": str(),
		}, "delegate", "until", "reason"),
		"AccessDelegation": object(map[string]*Schema{
			"id": str(), "reviewer": str(), "delegate": str(), "from": stamp(), "until": stamp(), "reason": str(), "created_by": str(),
			"ended_at": stamp(), "active": yes(),
		}, "id", "reviewer", "delegate", "from", "until", "reason", "created_by", "active"),
		"AccessDelegationList": page("AccessDelegation"),
		"AccessException": object(map[string]*Schema{
			"id": str(), "round_id": str(), "item_id": str(), "access_ref": str(), "display_name": str(), "accountable": str(),
			"reason": str(), "control": str(), "granted_by": str(), "granted_at": stamp(), "ends_at": stamp(), "asked_at": stamp(),
			"ended_at": stamp(), "end_reason": str(),
		}, "id", "round_id", "item_id", "access_ref", "display_name", "accountable", "reason", "control", "granted_by", "granted_at", "ends_at"),
		"AccessExceptionList": page("AccessException"),
		"AccessExceptionAnswer": object(map[string]*Schema{
			"answer": oneOf("renew", "end"), "reason": str(), "accountable": str(), "control": str(), "ends_at": stamp(),
		}, "answer", "reason"),
	}
}
