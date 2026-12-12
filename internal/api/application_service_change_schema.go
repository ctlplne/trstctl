// SPDX-License-Identifier: BUSL-1.1

package api

func serviceChangeSchemas() (plan, check, dependency *Schema) {
	decision := object(map[string]*Schema{
		"id": str(), "by": str(), "decision": {Type: "string", Enum: []string{"approved", "denied"}}, "at": timestamp(), "scope_digest": str(),
	}, "id", "by", "decision", "at", "scope_digest")
	exception := object(map[string]*Schema{
		"id": str(), "by": str(), "reason": str(), "at": timestamp(), "expires_at": timestamp(), "scope_digest": str(),
	}, "id", "by", "reason", "at", "expires_at", "scope_digest")
	report := object(map[string]*Schema{
		"revision": str(), "assignee": str(), "status": {Type: "string", Enum: []string{"open", "closed"}}, "reported_at": timestamp(), "valid_until": timestamp(), "approval": decision, "exception": exception,
	}, "revision", "assignee", "status", "reported_at", "valid_until")
	plan = object(map[string]*Schema{
		"system": str(), "ticket_id": str(), "reason": str(), "window_start": timestamp(), "window_end": timestamp(), "due_at": timestamp(), "report": report,
	}, "system", "ticket_id", "reason", "window_start", "window_end", "due_at")
	check = object(map[string]*Schema{
		"plan": plan, "case_id": str(), "scope_digest": str(), "action": str(), "window": str(), "deadline": str(), "exception_state": str(),
	}, "plan", "case_id", "scope_digest", "action", "window", "deadline")
	dependency = object(map[string]*Schema{"service": str(), "environment": str()}, "service", "environment")
	return plan, check, dependency
}
