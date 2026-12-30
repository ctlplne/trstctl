// SPDX-License-Identifier: BUSL-1.1

package api

// The wire shapes of the ServiceNow sync routes (see cmdbsync.go).
func cmdbSyncSchemas() map[string]*Schema {
	str := func() *Schema { return &Schema{Type: "string"} }
	stamp := func() *Schema { return &Schema{Type: "string", Format: "date-time"} }
	num := func() *Schema { return &Schema{Type: "integer"} }
	yes := func() *Schema { return &Schema{Type: "boolean"} }
	words := func() *Schema { return &Schema{Type: "array", Items: str()} }
	list := func(name string) *Schema { return &Schema{Type: "array", Items: ref(name)} }
	page := func(name string) *Schema {
		return object(map[string]*Schema{"items": list(name), "next_cursor": str()}, "items")
	}
	choice := func(values ...string) *Schema { return &Schema{Type: "string", Enum: values} }
	free := func() *Schema { return &Schema{Type: "object"} }
	secret := func() *Schema { return &Schema{Type: "string", Format: "password"} }
	settings := func(more map[string]*Schema) map[string]*Schema {
		out := map[string]*Schema{
			"name": str(), "url": str(), "auth": choice("basic", "api_key", "bearer"), "username": str(), "class": str(),
			"api": choice("cmdb_instance", "table"), "source": str(), "mode": choice("update", "link"), "scope": ref("CMDBSyncScope"),
			"fields": list("CMDBSyncField"), "relation_type": str(), "ca_pem": str(), "private_egress_cidrs": words(),
			"check_minutes": num(), "max_writes_per_minute": num(),
		}
		for name, schema := range more {
			out[name] = schema
		}
		return out
	}
	return map[string]*Schema{
		"CMDBSyncScope": object(map[string]*Schema{
			"include_imported": yes(), "owner_ids": words(), "issuer_contains": str(), "name_suffixes": words(),
		}),
		"CMDBSyncField":           object(map[string]*Schema{"column": str(), "value": str(), "ownership": choice("trstctl", "customer", "nobody")}, "column", "ownership"),
		"CMDBSyncSettings":        object(settings(nil), "name", "url", "class", "api", "source", "mode", "fields"),
		"CMDBSyncInstanceRequest": object(settings(map[string]*Schema{"credential": secret()}), "name", "url", "source"),
		"CMDBSyncInstance": object(map[string]*Schema{
			"id": str(), "settings": ref("CMDBSyncSettings"), "state": choice("draft", "enabled", "off"), "enabled_by": str(),
			"enabled_at": stamp(), "disabled_at": stamp(), "previewed": yes(), "paused_until": stamp(), "last_error": str(),
			"last_success_at": stamp(), "checked_at": stamp(), "created_at": stamp(), "counts": free(), "waiting": num(),
		}, "id", "settings", "state", "previewed", "created_at", "counts", "waiting"),
		"CMDBSyncInstanceList":      page("CMDBSyncInstance"),
		"CMDBSyncCredentialRequest": object(map[string]*Schema{"credential": secret()}, "credential"),
		"CMDBSyncPreviewRecord": object(map[string]*Schema{
			"certificate_id": str(), "name": str(), "action": choice("create", "update", "unchanged", "conflict", "duplicate", "missing", "cannot_write"),
			"sys_id": str(), "changes": words(), "note": str(),
		}, "certificate_id", "name", "action"),
		"CMDBSyncPreview": object(map[string]*Schema{"instance_id": str(), "total": num(), "records": list("CMDBSyncPreviewRecord")}, "instance_id", "total", "records"),
		"CMDBSyncEnableRequest": object(map[string]*Schema{
			"reason": {Type: "string", Description: "An independent reviewer must approve this reason and the preview. A missing or blank reason returns HTTP 400."},
		}),
		"CMDBSyncStopped": object(map[string]*Schema{"instance": ref("CMDBSyncInstance"), "stays": str()}, "instance", "stays"),
		"CMDBSyncConflict": object(map[string]*Schema{
			"field": str(), "ours": str(), "theirs": str(), "seen_at": stamp(),
		}, "field", "ours", "theirs", "seen_at"),
		"CMDBSyncDecisionRequest": object(map[string]*Schema{
			"field": str(), "decision": choice("keep", "overwrite", "recreate"), "reason": str(),
		}, "decision", "reason"),
		"CMDBSyncItem": object(map[string]*Schema{
			"instance_id": str(), "item_id": str(), "certificate_id": str(), "fingerprint": str(), "name": str(),
			"status": choice("synced", "conflict", "duplicate", "failed", "missing"), "digest": str(), "sys_id": str(),
			"written": free(), "kept": free(), "conflicts": list("CMDBSyncConflict"), "error": str(), "note": str(),
			"retry_at": stamp(), "synced_at": stamp(), "related_to": str(), "decision": ref("CMDBSyncDecisionRequest"),
		}, "instance_id", "item_id", "certificate_id", "fingerprint", "name", "status"),
		"CMDBSyncItemList": page("CMDBSyncItem"),
	}
}
