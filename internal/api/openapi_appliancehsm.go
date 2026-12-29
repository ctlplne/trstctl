// SPDX-License-Identifier: BUSL-1.1

package api

// The wire shapes of the routes for keys in an appliance's HSM (see
// appliancehsm.go).
func applianceHSMSchemas() map[string]*Schema {
	str := func() *Schema { return &Schema{Type: "string"} }
	stamp := func() *Schema { return &Schema{Type: "string", Format: "date-time"} }
	words := func() *Schema { return &Schema{Type: "array", Items: str()} }
	list := func(name string) *Schema {
		return object(map[string]*Schema{"items": {Type: "array", Items: ref(name)}}, "items")
	}
	return map[string]*Schema{
		"ApplianceHSMSupport": object(map[string]*Schema{"key_storage": str(), "vendor": str(), "name": str(), "pair_refused": str(),
			"pair_how": str(), "keys": words(), "key_note": str(), "removal": str(), "page": str()},
			"key_storage", "name", "keys", "removal", "page"),
		"ApplianceHSMSupportList": list("ApplianceHSMSupport"),
		"ApplianceHSMKey": object(map[string]*Schema{"target_id": str(), "destination": str(), "key_object": str(), "identity_id": str(),
			"state": str(), "custody": str(), "key_id": str(), "key_storage": str(), "partition": str(), "unit": str(),
			"certificate_fingerprint": str(), "previous_key_object": str(), "made_at": stamp(), "bound_at": stamp(), "keep_until": stamp(),
			"removed_at": stamp(), "why": str(), "set_up_by": str(), "read_at": stamp(), "removal_marked_by": str(), "removal_marked_at": stamp(),
			"license_note": str()}, "target_id", "key_object", "state"),
		"ApplianceHSMKeyList":           list("ApplianceHSMKey"),
		"ApplianceHSMKeyRemovedRequest": object(map[string]*Schema{"target_id": str(), "key_object": str()}, "target_id", "key_object"),
	}
}
