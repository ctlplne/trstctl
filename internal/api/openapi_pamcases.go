// SPDX-License-Identifier: BUSL-1.1

package api

// The wire shapes of the routes of cases for privileged access (see pamcases.go).
func pamCaseSchemas() map[string]*Schema {
	str := func() *Schema { return &Schema{Type: "string"} }
	stamp := func() *Schema { return &Schema{Type: "string", Format: "date-time"} }
	num := func() *Schema { return &Schema{Type: "integer"} }
	yes := func() *Schema { return &Schema{Type: "boolean"} }
	words := func() *Schema { return &Schema{Type: "array", Items: str()} }
	list := func(name string) *Schema { return &Schema{Type: "array", Items: ref(name)} }
	free := func() *Schema { return &Schema{Type: "object"} }
	frames := func() *Schema { return &Schema{Type: "array", Items: free()} }
	return map[string]*Schema{
		"PAMCaseSummary":         object(map[string]*Schema{"id": str(), "title": str(), "state": str(), "lead": str(), "opened_at": stamp(), "closed_at": stamp(), "sessions": num(), "member": yes()}, "id", "title", "state", "lead", "opened_at", "sessions", "member"),
		"PAMCaseList":            object(map[string]*Schema{"items": list("PAMCaseSummary"), "truncated": yes()}, "items", "truncated"),
		"PAMCasePerson":          object(map[string]*Schema{"subject": str(), "role": str(), "added_by": str(), "added_at": stamp(), "cannot_read": words()}, "subject", "role", "added_by", "added_at"),
		"PAMCaseSession":         object(map[string]*Schema{"id": str(), "linked_by": str(), "linked_at": stamp(), "withheld": str(), "target_type": str(), "target_id": str(), "holder": str(), "requested_by": str(), "status": str(), "started_at": stamp(), "recording": str(), "held": yes(), "gateway_id": str()}, "id", "linked_by", "linked_at"),
		"PAMCaseHold":            object(map[string]*Schema{"session_id": str(), "state": str(), "held_now": yes(), "meaning": str(), "by": str(), "at": stamp()}, "session_id", "state", "held_now", "meaning", "by", "at"),
		"PAMCaseHoldList":        object(map[string]*Schema{"items": list("PAMCaseHold")}, "items"),
		"PAMCaseEvidence":        object(map[string]*Schema{"id": str(), "installation_id": str(), "installation": str(), "session_id": str(), "manifest_sha256": str(), "started_at": stamp(), "sealed_at": stamp(), "bytes": num(), "chunks": num(), "added_by": str(), "added_at": stamp()}, "id", "installation_id", "installation", "session_id", "manifest_sha256", "started_at", "sealed_at", "bytes", "chunks", "added_by", "added_at"),
		"PAMCaseLook":            object(map[string]*Schema{"by": str(), "what": str(), "read": words(), "refused": words(), "at": stamp()}, "by", "what", "read", "refused", "at"),
		"PAMCase":                object(map[string]*Schema{"id": str(), "title": str(), "state": str(), "revision": num(), "lead": str(), "opened_by": str(), "opened_at": stamp(), "closed_at": stamp(), "member": yes(), "reason": str(), "finding": str(), "done": str(), "open_items": str(), "review_comment": str(), "reopen_reason": str(), "reviewed_by": str(), "single_operator_review": yes(), "people": list("PAMCasePerson"), "sessions": list("PAMCaseSession"), "holds": list("PAMCaseHold"), "evidence": list("PAMCaseEvidence"), "looks": list("PAMCaseLook"), "may_change": yes(), "may_manage_team": yes(), "may_release_holds": yes(), "may_review_alone": yes()}, "id", "title", "state", "revision", "lead", "opened_by", "opened_at", "member", "people", "sessions", "holds", "evidence", "looks", "may_change", "may_manage_team", "may_release_holds", "may_review_alone"),
		"PAMCaseTimelineItem":    object(map[string]*Schema{"at": stamp(), "source": str(), "kind": str(), "session_id": str(), "text": str(), "by": str()}, "at", "source", "kind", "text"),
		"PAMCaseTimeline":        object(map[string]*Schema{"items": list("PAMCaseTimelineItem"), "sessions": list("PAMCaseSession"), "left_out": words(), "truncated": yes()}, "items", "sessions", "left_out", "truncated"),
		"PAMCaseNote":            object(map[string]*Schema{"id": str(), "body": str(), "author": str(), "whole_team": yes(), "readers": words(), "added_at": stamp()}, "id", "body", "author", "whole_team", "readers", "added_at"),
		"PAMCaseNoteList":        object(map[string]*Schema{"items": list("PAMCaseNote"), "withheld": num()}, "items", "withheld"),
		"PAMCaseOpenRequest":     object(map[string]*Schema{"title": str(), "reason": str(), "lead": str(), "investigators": words(), "subjects": words()}, "title", "reason"),
		"PAMCasePersonRequest":   object(map[string]*Schema{"subject": str(), "role": str(), "remove": yes()}, "subject", "role"),
		"PAMCaseSessionRequest":  object(map[string]*Schema{"session_id": str()}, "session_id"),
		"PAMCaseEvidenceRequest": object(map[string]*Schema{"installation_id": str(), "session_id": str(), "manifest": free(), "manifest_signature": str(), "frames": frames()}, "installation_id", "manifest_signature", "frames"),
		"PAMCaseLineRequest":     object(map[string]*Schema{"happened_at": stamp(), "text": str()}, "happened_at", "text"),
		"PAMCaseNoteRequest":     object(map[string]*Schema{"body": str(), "readers": words()}, "body"),
		"PAMCaseSubmitRequest":   object(map[string]*Schema{"finding": str(), "done": str(), "open_items": str(), "revision": num()}, "finding", "done", "open_items"),
		"PAMCaseReviewRequest":   object(map[string]*Schema{"accept": yes(), "comment": str(), "holds": str(), "single_operator": yes(), "revision": num()}, "accept"),
		"PAMCaseReopenRequest":   object(map[string]*Schema{"reason": str()}, "reason"),
		"PAMCaseExport":          object(map[string]*Schema{"format": str(), "signed": str(), "document": str(), "left_out": words()}, "format", "signed", "document", "left_out"),
		"PAMCaseChanged":         object(map[string]*Schema{"id": str()}, "id"),
	}
}
