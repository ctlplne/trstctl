// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/store"
)

func applicationEstateSchemas() map[string]*Schema {
	n := &Schema{Type: "integer"}
	flag := &Schema{Type: "boolean"}
	array := func(item *Schema, limit int) *Schema { return &Schema{Type: "array", Items: item, MaxItems: limit} }
	entries := func(s *Schema) *Schema { return array(s, cbom.MaxTraceEntries) }
	input := object(map[string]*Schema{"file": str(), "digest": str(), "library": str(), "version": str()}, "library")
	skipped := object(map[string]*Schema{"file": str(), "reason": str()}, "file", "reason")
	sourceCall := func(result bool) *Schema {
		s := object(map[string]*Schema{"file": str(), "digest": str(), "line": n, "symbol": str(), "language": str(), "library": str(), "algorithm": str(), "generated": flag},
			"file", "digest", "line", "symbol", "language", "library", "algorithm")
		if result {
			s.Properties["version"] = str()
			s.Properties["state"] = str()
			s.Required = append(s.Required, "state")
		}
		return s
	}
	instance := object(map[string]*Schema{
		"identity_id": str(), "target_id": str(), "revision": str(), "address": str(), "process": str(), "image_digest": str(), "observed_at": timestamp(),
	}, "identity_id", "target_id", "revision", "address", "process", "image_digest", "observed_at")
	link := object(map[string]*Schema{"identity_id": str(), "target_id": str(), "state": str(), "instance": instance}, "identity_id", "target_id", "state")
	trace := object(map[string]*Schema{
		"source_report": str(), "build_record": str(), "runtime_record": str(), "repository": str(), "commit": str(), "image_digest": str(), "built_at": timestamp(),
		"examined": n, "calls": entries(sourceCall(false)), "skipped": entries(skipped), "inputs": entries(input), "instances": entries(instance),
	}, "source_report", "build_record", "runtime_record", "repository", "commit", "image_digest", "built_at", "examined", "calls", "inputs", "instances")
	linked := object(map[string]*Schema{
		"state": str(), "repository": str(), "commit": str(), "image_digest": str(), "examined": n, "calls": entries(sourceCall(true)), "declared_only": entries(input),
		"skipped": entries(skipped), "targets": array(link, store.MaxApplicationListeners), "linked": n,
	}, "state", "repository", "commit", "image_digest", "examined", "calls", "targets", "linked")
	target := object(map[string]*Schema{"target_id": str(), "revision": str()}, "target_id", "revision")
	clientReport := object(map[string]*Schema{
		"client": str(), "target_id": str(), "scope_digest": str(), "observed_at": timestamp(), "observed_fingerprint": str(), "evidence_digest": str(),
		"outcome": {Type: "string", Enum: []string{"accepted", "rejected", "unreachable"}},
	}, "client", "target_id", "scope_digest", "observed_at", "evidence_digest", "outcome")
	clientResult := object(map[string]*Schema{"client": str(), "target_id": str(), "state": str(), "report": clientReport}, "client", "target_id", "state")
	clientCheck := object(map[string]*Schema{
		"identity_id": str(), "scope_digest": str(), "expected": n, "accepted": n, "results": array(clientResult, cbom.MaxClientChecks),
	}, "identity_id", "scope_digest", "expected", "accepted", "results")
	pilotPlan := object(map[string]*Schema{"id": uuid(), "authority_id": str(), "key_digest": str()}, "id", "authority_id", "key_digest")
	pilotWave := object(map[string]*Schema{
		"index": n, "name": str(), "status": str(), "targets": array(ref("PQCPilotTarget"), 64), "results": array(ref("PQCPilotResult"), 64),
	}, "index", "name", "status", "targets")
	pilotSnapshot := object(map[string]*Schema{
		"id": uuid(), "tenant_id": uuid(), "authority_id": str(), "name": str(), "status": str(),
		"created_at": timestamp(), "require_observed_traffic": flag, "waves": array(pilotWave, 16),
	}, "id", "tenant_id", "authority_id", "name", "status", "created_at", "require_observed_traffic", "waves")
	pilotEvidence := object(map[string]*Schema{"issuer": str(), "observation": pilotSnapshot, "signed_report": str()}, "observation")
	pilotEndpoint := object(map[string]*Schema{
		"target_id": str(), "state": str(), "relay": str(), "traffic": str(), "finding_id": str(), "last_seen": timestamp(),
	}, "target_id", "state")
	pilotCheck := object(map[string]*Schema{
		"identity_id": str(), "id": uuid(), "authority_id": str(), "issuer": str(), "state": str(), "signature_verified": flag,
		"expected": n, "confirmed": n, "results": array(pilotEndpoint, store.MaxApplicationBackends),
	}, "identity_id", "id", "authority_id", "state", "signature_verified", "expected", "confirmed")
	certificate := object(map[string]*Schema{
		"pilot":       pilotPlan,
		"identity_id": str(), "review_id": str(), "direction": {Type: "string", Enum: []string{"replace", "rollback"}}, "fingerprint": str(),
		"targets": array(target, store.MaxApplicationBackends),
		"clients": array(str(), cbom.MaxClientsPerCertificate), "client_reports": array(clientReport, cbom.MaxClientChecks),
	}, "identity_id", "direction")
	asset := object(map[string]*Schema{
		"kind": {Type: "string", Enum: []string{"volume", "database", "kms_key", "supplier_device", "directory"}}, "id": str(), "source": str(), "key_id": str(), "revision": str(),
	}, "kind", "id", "source")
	observation := object(map[string]*Schema{
		"kind": asset.Properties["kind"], "id": str(), "observed_at": timestamp(), "state": str(), "algorithm": str(), "key_id": str(), "revision": str(), "digest": str(),
	}, "kind", "id", "observed_at", "state")
	report := object(map[string]*Schema{
		"source": str(), "status": {Type: "string", Enum: []string{"succeeded", "failed", "partial"}}, "reported_at": timestamp(), "observations": entries(observation),
	}, "source", "status", "reported_at")
	assetCheck := object(map[string]*Schema{
		"asset": asset, "source_status": str(), "reported_at": timestamp(), "observation": observation, "state": str(), "reason": str(),
	}, "asset", "source_status", "state")
	plan, check, dependency := serviceChangeSchemas()
	linkedService := object(map[string]*Schema{"service": str(), "environment": str(), "owner_id": str(), "state": str()}, "service", "environment", "state")
	service := object(map[string]*Schema{
		"depends_on": array(dependency, cbom.MaxServiceDependencies), "change": plan,
		"assets": entries(asset), "asset_reports": entries(report),
		"trace":   trace,
		"service": str(), "environment": str(), "owner_id": str(), "business_impact": str(), "certificates": array(certificate, store.MaxApplicationIdentities),
	}, "service", "environment")
	catalog := object(map[string]*Schema{
		"version": n, "tenant_id": uuid(), "application_id": str(), "source": str(), "revision": str(),
		"observed_at": timestamp(), "valid_until": timestamp(), "complete": flag, "services": array(service, store.MaxApplicationIdentities),
	}, "version", "tenant_id", "application_id", "source", "revision", "observed_at", "valid_until", "complete", "services")
	assessment := object(map[string]*Schema{"strength": str(), "quantum_vulnerable": flag, "out_of_policy": flag, "reasons": array(str(), 0)}, "strength", "quantum_vulnerable", "out_of_policy")
	leaf := object(map[string]*Schema{
		"id": uuid(), "fingerprint": str(), "status": str(), "evidence": str(), "subject": str(), "issuer": str(), "key_id": str(), "algorithm": str(), "bits": n, "not_after": timestamp(), "assessment": assessment,
	}, "id", "fingerprint", "status", "evidence")
	owner := object(map[string]*Schema{"id": uuid(), "application": str(), "service": str(), "environment": str()}, "id", "application", "service", "environment")
	destination := object(map[string]*Schema{
		"target_id": str(), "revision": str(), "enabled": flag, "last_delivery_fingerprint": str(), "last_delivery_status": str(), "last_delivery_at": timestamp(),
	}, "target_id", "revision", "enabled", "last_delivery_fingerprint", "last_delivery_status", "last_delivery_at")
	identity := object(map[string]*Schema{
		"pilot":   pilotEvidence,
		"version": n, "tenant_id": uuid(), "identity_id": uuid(), "name": str(), "owner_name": str(), "status": str(), "generated_at": timestamp(),
		"owner": owner, "current": leaf, "predecessor": leaf, "destination": destination, "backend_verification": applicationVerificationSchema(),
	}, "version", "tenant_id", "identity_id", "name", "status", "generated_at", "owner", "owner_name")
	coverage := object(map[string]*Schema{
		"pilot_checks": array(pilotCheck, store.MaxApplicationIdentities),
		"dependencies": array(linkedService, cbom.MaxServiceDependencies), "change": check,
		"client_checks": array(clientCheck, store.MaxApplicationIdentities),
		"asset_checks":  entries(assetCheck),
		"trace":         linked,
		"service":       str(), "environment": str(), "owner_id": str(), "business_impact": str(), "state": str(), "expected_targets": n, "verified_targets": n,
	}, "service", "environment", "owner_id", "state", "expected_targets", "verified_targets")
	gap := object(map[string]*Schema{"client": str(), "dependency": dependency, "asset_id": str(), "asset_kind": str(), "source": str(), "reason": str(), "service": str(), "environment": str(), "identity_id": str(), "target_id": str()}, "reason")
	comparison := object(map[string]*Schema{
		"tenant_id": uuid(), "application_id": str(), "source": str(), "revision": str(), "as_of": timestamp(), "state": str(),
		"expected_services": {OneOf: []*Schema{n, {Type: "null"}}}, "covered_services": n, "services": array(coverage, store.MaxApplicationIdentities), "gaps": array(gap, 0),
	}, "tenant_id", "application_id", "source", "revision", "as_of", "state", "expected_services", "covered_services", "services", "gaps")
	review := object(map[string]*Schema{
		"review_id": str(), "previous_review_id": str(), "catalog_sha256": str(), "reviewed_at": timestamp(), "reviewer": str(),
	}, "review_id", "reviewed_at", "catalog_sha256", "reviewer")
	change := object(map[string]*Schema{
		"asset_id": str(), "asset_kind": str(), "source": str(),
		"kind": str(), "service": str(), "environment": str(), "identity_id": str(), "target_id": str(), "before": str(), "after": str(),
	}, "kind", "service", "environment")
	result := object(map[string]*Schema{
		"active_review_id": str(), "catalog_review": ref("ApplicationCatalogReview"), "reviewed_catalog": ref("ApplicationCatalog"), "catalog_changes": array(change, 0),
		"tenant_id": uuid(), "application_id": str(), "as_of": timestamp(), "identities": array(ref("ApplicationEstateIdentity"), store.MaxApplicationIdentities),
		"comparison": ref("ApplicationCatalogComparison"), "catalog_sha256": str(),
	}, "tenant_id", "application_id", "as_of", "identities")
	return map[string]*Schema{"ApplicationTicketSelection": applicationTicketSelectionSchema(), "ApplicationTicketStatus": applicationTicketStatusSchema(), "ApplicationCatalogReview": review, "ApplicationCatalog": catalog, "ApplicationEstateIdentity": identity, "ApplicationCatalogComparison": comparison, "ApplicationEstate": result}
}
