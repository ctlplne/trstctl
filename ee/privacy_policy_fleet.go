// SPDX-License-Identifier: LicenseRef-trstctl-EE

package ee

import (
	"trstctl.com/trstctl/ee/policyfleet"
	"trstctl.com/trstctl/internal/events"
)

// Central policy: each event holds the whole record as it is afterwards. A release
// and what it replaced can name members, owners and who decided.

const (
	personExact = events.PrivacyFieldIdentityExact
	personToken = events.PrivacyFieldSubjectToken
	freeText    = events.PrivacyFieldFreeTextClear
)

// changeSetPrivacyRules are the places of a change set that can name a person.
func changeSetPrivacyRules(at string) []events.PrivacyFieldRule {
	return []events.PrivacyFieldRule{
		licensedPrivacyRule(at+"/name", personToken),
		// Settings documents, checked as a change set checks them: they name no person.
		licensedPrivacyRule(at+"/profiles/*/spec", events.PrivacyFieldOpaqueExact),
		licensedPrivacyRule(at+"/deployment_targets/*/config", events.PrivacyFieldOpaqueExact),
		licensedPrivacyRule(at+"/members/*/subject", personExact),
		licensedPrivacyRule(at+"/members/*/display_name", freeText),
		licensedPrivacyRule(at+"/members/*/email", personExact),
		licensedPrivacyRule(at+"/owners/*/name", personToken),
		licensedPrivacyRule(at+"/owners/*/email", personExact),
		licensedPrivacyRule(at+"/owners/*/escalation_chain/*", personToken),
		licensedPrivacyRule(at+"/secret_projects/*/members/*/subject", personExact),
	}
}

func releasePrivacyRules(at string) []events.PrivacyFieldRule {
	return append([]events.PrivacyFieldRule{
		licensedPrivacyRule(at+"/name", personToken),
		licensedPrivacyRule(at+"/description", freeText),
		licensedPrivacyRule(at+"/created_by", personExact),
		licensedPrivacyRule(at+"/approved_by", personToken),
	}, changeSetPrivacyRules(at+"/change_set")...)
}

func itemPrivacyRules(at string) []events.PrivacyFieldRule {
	return []events.PrivacyFieldRule{
		licensedPrivacyRule(at+"/*/key", personToken),
		licensedPrivacyRule(at+"/*/error", freeText),
	}
}

func policyFleetPrivacyEvents(entry func(string, int, events.PrivacyEventPolicy) licensedPrivacyEventPolicy) []licensedPrivacyEventPolicy {
	release := typedLicensedPrivacyPolicy[policyfleet.Release](releasePrivacyRules("")...)
	siteRules := []events.PrivacyFieldRule{
		licensedPrivacyRule("/name", personToken),
		licensedPrivacyRule("/center_name", personToken),
		licensedPrivacyRule("/reader", personExact),
		licensedPrivacyRule("/created_by", personExact),
		licensedPrivacyRule("/report/why", freeText),
		licensedPrivacyRule("/report/drift/*/key", personToken),
		licensedPrivacyRule("/report/exemptions/*/object/key", personToken),
		licensedPrivacyRule("/report/exemptions/*/accountable_owner", personToken),
		licensedPrivacyRule("/report/exemptions/*/reason", freeText),
		licensedPrivacyRule("/report/exemptions/*/compensating_control", freeText),
	}
	site := typedLicensedPrivacyPolicy[policyfleet.Site](append(siteRules, itemPrivacyRules("/report/items")...)...)
	rollout := typedLicensedPrivacyPolicy[policyfleet.Rollout](
		licensedPrivacyRule("/why", freeText),
		licensedPrivacyRule("/started_by", personExact),
		licensedPrivacyRule("/left_out/*/reason", freeText),
		licensedPrivacyRule("/left_out/*/decided_by", personExact),
	)
	centerRules := []events.PrivacyFieldRule{
		licensedPrivacyRule("/name", personToken),
		licensedPrivacyRule("/agreed_by", personExact),
		licensedPrivacyRule("/why", freeText),
		licensedPrivacyRule("/last_error", freeText),
		licensedPrivacyRule("/drift/*/key", personToken),
		licensedPrivacyRule("/history/*/by", personExact),
		licensedPrivacyRule("/history/*/name", personToken),
		licensedPrivacyRule("/history/*/not_restored/*/key", personToken),
		licensedPrivacyRule("/history/*/not_restored/*/reason", freeText),
	}
	centerRules = append(centerRules, itemPrivacyRules("/items")...)
	centerRules = append(centerRules, releasePrivacyRules("/offer/release")...)
	centerRules = append(centerRules, changeSetPrivacyRules("/history/*/change_set")...)
	centerRules = append(centerRules, changeSetPrivacyRules("/history/*/undo")...)
	center := typedLicensedPrivacyPolicy[policyfleet.Center](centerRules...)
	exemption := typedLicensedPrivacyPolicy[policyfleet.Exemption](
		licensedPrivacyRule("/object/key", personToken),
		licensedPrivacyRule("/accountable_owner", personToken),
		licensedPrivacyRule("/reason", freeText),
		licensedPrivacyRule("/compensating_control", freeText),
		licensedPrivacyRule("/granted_by", personExact),
		licensedPrivacyRule("/closed_by", personExact),
		licensedPrivacyRule("/closure_evidence", freeText),
	)
	out := make([]licensedPrivacyEventPolicy, 0, len(policyfleet.AllEvents))
	policies := map[string]events.PrivacyEventPolicy{"release": release, "site": site, "rollout": rollout, "center": center, "exemption": exemption}
	for _, eventType := range policyfleet.AllEvents {
		out = append(out, entry(eventType, 1, policies[policyfleet.KindOfEvent(eventType)]))
	}
	return out
}
