// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// A provider's staff work in a customer's workspace for a limited time. What they make there
// that authenticates somebody, or carries a key to an address they chose, can go on working
// after they left. This walks the API contract for the operations that answer with such a thing
// or take a reference to its key. Each one is refused for a work session, ends with it, or is
// listed here with the reason why it may outlive it. A new one fails until somebody decides.

var (
	handsOut = regexp.MustCompile(`^(token|password|private_key|private_key_pem|secret|client_secret|account_secret|credential|enrollment|certificate|certificate_pem|kubeconfig)$`)
	takesKey = regexp.MustCompile(`(token|secret|credential|password|client_cert|hmac_key|signing_key)_ref$|^(events_url|webhook_url|public_key)$`)
)

const (
	refusedInASession = "refused"
	endsWithSession   = "ends with the session"
)

var credentialDecisions = func() map[string]string {
	out := map[string]string{}
	for decision, operations := range map[string]string{
		refusedInASession: "createAPIToken createOwnAPIKey issueAccessRun issueEphemeralAPIKey rotateACMEEABCredential " +
			"registerKMIPClient issueKMIPClientEnrollment createMDMSCEPPolicy updateMDMSCEPPolicy mintEdgeDelegation " +
			"putAuditFeed registerObserver updateObserver createNotificationChannel updateNotificationChannel " +
			"createComplianceReportSchedule applyChangeSet setPAMTargetFolder " +
			"revokeAccessBundleStandingApproval putTenantSignIn approveCACeremony " +
			"registerPAMTarget updatePAMTarget putTicketIntakeSchedule putMDMPollSchedule putCMDBReconcileSchedule",
		endsWithSession: "createEnrollmentToken openPAMSession openPAMEmergencySession",
		"answers without a new secret: it previews, ends or narrows": "previewAuditFeed planChangeSet createPolicyRelease " +
			"previewComplianceReportSchedule previewMDMSCEPPolicy previewMDMSCEPPolicyUpdate previewSSHCertificate " +
			"previewAttestedSSHUserCert revokePAMSession terminatePAMSession disablePAMTarget checkPAMTargetHealth " +
			"" +
			"revokeDynamicSecretLease retireAWSHoneyToken revokeEdgeDelegation revokeCAAuthority checkInPAMCheckout",
		"issues a certificate, which is the work the customer allowed the role for; it expires on its own and can be revoked": "" +
			"issueBrokerAgentIdentity issueHierarchyLeaf issueEphemeralCredential resumeExternalCAHeldIssue issueExternalCA " +
			"issueSSHCertificate issueAttestedSSHUserCert issueAttestedSVID issuePKISecret handOverIdentities takeBackIdentities",
		"makes or imports a certificate authority, whose key stays in the signer": "createRootCA createIntermediateCA " +
			"importOfflineRootCA importOfflineIntermediateCA issueIntermediateCAFromCSR importExistingCA importCAKey " +
			"crossSignCAAuthority crossSignBreakglass importOfflineRootCrossSign rekeyOfflineRoot rekeyCAAuthority rotateCAAuthority",
		"hands out a password of one of the customer's systems for a limited time, and is listed with the session": "" +
			"revealPAMCheckout openPAMEmergencyCheckout issueDynamicSecretLease renewDynamicSecretLease createShare",
		"is a decoy, which opens nothing": "createHoneyToken rearmAWSHoneyToken",
		"takes a public certificate and no secret": "ingestCertificate publishSPIFFEUpstreamJWTKey createIssuer " +
			"createCACeremony cancelCACeremony",
		"calls a system that the deployment already permits": "createServiceNowTicket dispatchResponseIntegrations closeIncidentExecution " +
			"testNotificationChannel " +
			"receiveSecretRepositoryWebhook ingestThirdPartySecretScan",
		"carries its own credential and cannot be called with a session": "machineLogin callMCPTool",
	} {
		for _, operation := range strings.Fields(operations) {
			out[operation] = decision
		}
	}
	return out
}()

func TestEveryRouteThatMakesACredentialHasADecisionForAWorkSession(t *testing.T) {
	a := New(nil, nil, nil)
	schemas := a.spec.Components.Schemas
	carries := func(s *Schema, pattern *regexp.Regexp) bool {
		found := false
		visitSchema(s, schemas, map[*Schema]bool{}, func(s *Schema) {
			for name, property := range s.Properties {
				found = found || property.Type != "boolean" && pattern.MatchString(name)
			}
		})
		return found
	}
	seen := map[string]bool{}
	for _, r := range a.routes() {
		if !r.mutation && r.method == http.MethodGet {
			continue
		}
		if !carries(schemas[r.resSchema], handsOut) && !carries(schemas[r.reqSchema], takesKey) {
			continue
		}
		seen[r.opID] = true
		decision := credentialDecisions[r.opID]
		switch {
		case decision == "":
			t.Errorf("%s %s (%s) hands out or keys something: decide what a provider's work session may do with it", r.method, r.path, r.opID)
		case r.mutation && r.perm != "" && (decision == refusedInASession) != (providerWorkRefusalFor(r) != ""):
			t.Errorf("%s is decided %q, and the route does otherwise", r.opID, decision)
		}
	}
	for operation := range credentialDecisions {
		if !seen[operation] {
			t.Errorf("%s is listed with a decision and hands out nothing any more", operation)
		}
	}
}

func TestAWorkSessionIsToldWhyItCannotSetUpWhatOutlivesIt(t *testing.T) {
	a := New(nil, nil, nil)
	ran := map[string]bool{}
	for _, r := range a.routes() {
		if providerWorkOutlives[r.opID] == "" {
			continue
		}
		handler := a.providerWorkRoute(r, func(http.ResponseWriter, *http.Request) { ran[r.opID] = true })
		request := httptest.NewRequest(r.method, "/", nil)
		request = request.WithContext(context.WithValue(request.Context(), principalCtxKey,
			authz.Principal{TenantID: "t", Subject: "provider:p", ProviderWork: true}))
		answer := httptest.NewRecorder()
		handler(answer, request)
		if answer.Code != http.StatusForbidden || !strings.Contains(answer.Body.String(), "after the session ends") {
			t.Errorf("%s in a work session = %d %s", r.opID, answer.Code, answer.Body.String())
		}
	}
	if len(ran) != 0 {
		t.Errorf("refused operations ran: %v", ran)
	}
}
