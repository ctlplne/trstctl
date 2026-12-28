// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"net/url"
	"regexp"
	"strings"
)

// consolePages are the names of the console's pages, as its menu says them.
var consolePages = map[string]string{
	"/": "Home", "/access/campaigns": "Recurring access reviews", "/admin/access": "Access", "/admin/system": "System", "/agents": "Agents",
	"/approvals": "Requests waiting for approval", "/ca-hierarchy": "Certificate authorities", "/central-policy": "Central policy", "/certificates": "Certificates",
	"/codesign":  "Software Trust",
	"/cmdb-sync": "ServiceNow sync", "/connectors": "Where credentials are installed", "/discovery": "Discover",
	"/identities": "Machine identities", "/incidents": "Security incidents", "/notifications": "Alerts and delivery",
	"/owners": "Owners", "/policy": "Policy", "/risk": "What to fix first", "/secrets": "Secrets",
	"/secrets/engines": "Secrets", "/secrets/sync": "Secrets",
}

// actionPage is the console page on which a person acts on the alert.
func actionPage(a Alert) string {
	identity, certificate := "/identities", "/certificates"
	if a.IdentityID != "" {
		identity += "?identity=" + url.QueryEscape(a.IdentityID)
	}
	if a.CertificateID != "" {
		certificate += "/" + url.PathEscape(a.CertificateID)
	}
	switch a.Kind {
	case KindRenewalFailed, KindRenewalRecovered, KindDeliveryFailed, KindEndpointContainmentFailed,
		KindEndpointVerificationFailed, KindEndpointUnreachable:
		if a.IdentityID == "" {
			return certificate
		}
		return identity
	case KindCertificateExpiry, KindCertificateEnded, KindRevokedInService, KindKeyCompromised, KindCompromiseDeclared,
		KindEmergencyCertificate, KindCAReplacement, KindRevocationRefused:
		return certificate
	case KindHostFileChanged:
		if a.CertificateID == "" {
			return "/agents"
		}
		return certificate
	case KindRevocationHealth:
		if a.CertificateID == "" {
			return "/ca-hierarchy"
		}
		return certificate
	case KindCAHorizon, KindCAValidityCompression:
		return "/ca-hierarchy"
	case KindAgentResultNotRecorded, KindHeldKeyNotProven, KindAgentKeyReused, KindAgentOffline:
		return "/agents"
	case KindUnexpectedIssuance, KindCredentialDrift:
		return "/discovery"
	case KindApprovalRequest:
		if id, ok := strings.CutPrefix(a.OperationID, "approval-"); ok && id != "" {
			return "/approvals?request=" + url.QueryEscape(id)
		}
		return "/approvals"
	case KindEmergencyAccess, KindEmergencyRespondersChanged, KindSessionRiskAlert, KindRecordingIncomplete,
		KindCheckoutRotationBlocked, KindSessionAccountRotationBlocked:
		if strings.HasPrefix(a.RecordingPath, "/") {
			return a.RecordingPath
		}
		return "/admin/access"
	case KindSigningKeyStopped:
		return "/codesign"
	case KindOwnershipReattestation:
		return "/owners"
	case KindSitesHandedOver:
		return identity
	case KindOwnershipHandoff, KindOwnershipRoleRequest, KindNotificationChannelTest, KindChannelFailing:
		return "/notifications"
	case KindProviderAccess:
		return "/"
	case KindComplianceReportReady:
		return "/policy"
	case KindRestoreDrillFailed, KindRestoreDrillSkipped, KindRestoreDrillObjective, KindBillingSyncHeld,
		KindBillingSyncFailed, KindPSATicketFailed:
		return "/admin/system"
	case KindUrgentRisk:
		return "/risk"
	case KindHoneyTokenTriggered, KindHoneyTokenWatchGap:
		return "/secrets/engines"
	case KindScopedSyncDeliveryFailed, KindSecretChangedOutside:
		return "/secrets/sync"
	case KindTargetRefuses, KindValidationRecordLeft:
		return "/connectors"
	case KindCMDBConflict:
		return "/cmdb-sync"
	case KindCaseHoldEnded:
		return "/access/cases"
	case KindAccessReviewWaiting:
		return "/access/campaigns"
	case KindPolicyDrift:
		return "/central-policy"
	case KindResponseIntegration:
		return "/incidents"
	}
	return "/notifications"
}

// pageWords names the page of a console path for a reader without its address.
func pageWords(path string) string {
	path, _, _ = strings.Cut(path, "?")
	if name := consolePages[path]; name != "" {
		return name
	}
	if parent := path[:max(strings.LastIndex(path, "/"), 0)]; consolePages[parent] != "" {
		return consolePages[parent]
	}
	return "Home"
}

// pathInText is a console path that a queued text names.
var pathInText = regexp.MustCompile(`(^| )(/(?:identities|certificates|secrets|notifications|approvals|owners)(?:\?[A-Za-z0-9_=&%-]+)?)`)

// linked gives the alert's reader the way to the page: with the public address of the
// installation a link, without it the page's name. A path that a text already names is
// made such a link where it stands.
func linked(a Alert) Alert {
	if a.Report != nil {
		a.Detail = strings.Replace(a.Detail, "Download it with GET "+a.Report.DownloadPath+".",
			"To download it, run: trstctl-cli compliance report-runs download "+a.Report.RunID, 1)
	}
	inText := pathInText.MatchString(a.Detail)
	a.Detail = pathInText.ReplaceAllStringFunc(a.Detail, func(found string) string {
		parts := pathInText.FindStringSubmatch(found)
		if a.LinkBase != "" {
			return parts[1] + a.LinkBase + parts[2]
		}
		return parts[1] + "the " + pageWords(parts[2]) + " page of the console"
	})
	// The warning about one certificate has its own link (CertificateLink).
	if inText || a.Kind == KindCertificateExpiry && a.CertificateID != "" {
		return a
	}
	path := actionPage(a)
	if a.LinkBase != "" {
		a.Link = "open " + a.LinkBase + path
	} else {
		a.Link = "in the console, open " + pageWords(path)
	}
	return a
}
