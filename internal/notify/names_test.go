// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

const (
	anaSubject   = "8a3c0000-1111-4222-8333-444455556666"
	benSubject   = "00u1benbyokta7Kd"
	identityID   = "1d000000-0000-4000-8000-000000000001"
	certID       = "ce000000-0000-4000-8000-000000000002"
	sessionID    = "5e000000-0000-4000-8000-000000000003"
	decoyID      = "dc000000-0000-4000-8000-000000000004"
	requestID    = "4e000000-0000-4000-8000-000000000005"
	noRecordID   = "99000000-0000-4000-8000-000000000009"
	publicOrigin = "https://console.example.com"
)

type fakeNames struct{}

func (fakeNames) SubjectNames(_ context.Context, _ string, subjects []string) (map[string]string, error) {
	known := map[string]string{anaSubject: "Ana Lopez <ana@example.com>", benSubject: "Ben Okafor"}
	out := map[string]string{}
	for _, subject := range subjects {
		if known[subject] != "" {
			out[subject] = known[subject]
		}
	}
	return out, nil
}

func (fakeNames) ThingNames(_ context.Context, _ string, ids []string) (map[string]store.ThingName, error) {
	known := map[string]store.ThingName{
		identityID: {Name: "shop.example.com"},
		certID:     {Certificate: true, SANs: []string{"api.example.com", "www.example.com"}},
		sessionID:  {Name: "of " + anaSubject + " on ssh/web-01"},
		decoyID:    {Name: "payroll-backup-key"},
	}
	out := map[string]store.ThingName{}
	for _, id := range ids {
		if thing, ok := known[id]; ok {
			out[id] = thing
		}
	}
	return out, nil
}

type capture struct {
	name string
	got  Alert
}

func (c *capture) Name() string { return c.name }
func (c *capture) Notify(_ context.Context, a Alert) error {
	c.got = a
	return nil
}

func deliver(t *testing.T, channel string, a Alert, mayRead bool) Alert {
	t.Helper()
	sent := &capture{name: channel}
	d := NewDispatcher(sent)
	d.SetPublicOrigin(publicOrigin)
	d.SetNames(fakeNames{}, func(context.Context, string, string) (Sight, error) { return Sight{People: mayRead}, nil })
	a.TenantID = "tenant"
	words := d.wordings(context.Background(), func() Alert { a.LinkBase = publicOrigin; return a }())
	if err := sent.Notify(context.Background(), words.forChannel(channel)); err != nil {
		t.Fatal(err)
	}
	return sent.got
}

// Each row is an alert as its producer queues it, and what its reader must find in the text.
var alertsByKind = []struct {
	alert Alert
	says  []string
}{
	{Alert{Kind: KindCertificateExpiry, CertificateID: certID, Subject: "shop.example.com", Serial: "0a1b"}, []string{"shop.example.com"}},
	{Alert{Kind: KindRenewalFailed, IdentityID: identityID, Subject: "shop.example.com", Detail: "A renewal attempt failed. Open /identities?identity=" + identityID + ". Verify."}, []string{"shop.example.com"}},
	{Alert{Kind: KindRenewalRecovered, IdentityID: identityID, Subject: "shop.example.com"}, []string{"shop.example.com"}},
	{Alert{Kind: KindDeliveryFailed, IdentityID: identityID, Subject: "shop.example.com", Detail: "shop.example.com is not installed. See /identities?identity=" + identityID + "."}, []string{"shop.example.com"}},
	{Alert{Kind: KindRevokedInService, CertificateID: certID, Subject: "shop.example.com"}, []string{"shop.example.com"}},
	{Alert{Kind: KindCertificateEnded, Subject: "shop.example.com"}, []string{"shop.example.com"}},
	{Alert{Kind: KindCAReplacement, CertificateID: certID, Subject: "shop.example.com"}, []string{"shop.example.com"}},
	{Alert{Kind: KindRevocationRefused, CertificateID: certID, Subject: "shop.example.com"}, []string{"shop.example.com"}},
	{Alert{Kind: KindKeyCompromised, CertificateID: certID, Detail: "The private key of shop.example.com was compromised."}, []string{"shop.example.com"}},
	{Alert{Kind: KindCompromiseDeclared, Detail: anaSubject + " revoked shop.example.com for key compromise."}, []string{"Ana Lopez", "shop.example.com"}},
	{Alert{Kind: KindEmergencyCertificate, Subject: "shop.example.com", Detail: "An emergency certificate for shop.example.com was issued. Approved by " + anaSubject + ", " + benSubject + ". Requested by " + benSubject + "."}, []string{"Ana Lopez", "Ben Okafor"}},
	{Alert{Kind: KindUnexpectedIssuance, Subject: "rogue.example.com"}, []string{"rogue.example.com"}},
	{Alert{Kind: KindCredentialDrift, Subject: "/etc/tls/shop.pem"}, []string{"/etc/tls/shop.pem"}},
	{Alert{Kind: KindHostFileChanged, Subject: "nginx on web-01", CertificateID: certID}, []string{"nginx on web-01"}},
	{Alert{Kind: KindResponseIntegration, Subject: "Rotate " + identityID, Detail: "Asked by " + anaSubject}, []string{"shop.example.com", "Ana Lopez"}},
	{Alert{Kind: KindNotificationChannelTest, Subject: "Test", Detail: "Sent by " + anaSubject + "."}, []string{"Ana Lopez"}},
	{Alert{Kind: KindApprovalRequest, OperationID: "approval-" + requestID, Subject: identityID, Detail: anaSubject + " asks to revoke a certificate\nCertificate: " + identityID}, []string{"Ana Lopez", "shop.example.com"}},
	{Alert{Kind: KindEmergencyAccess, Subject: "ssh/web-01", Detail: anaSubject + " opened emergency access to ssh/web-01 as root without approval: outage."}, []string{"Ana Lopez"}},
	{Alert{Kind: KindSigningKeyStopped, Subject: "release-key", Detail: anaSubject + " switched off signing key release-key."}, []string{"Ana Lopez", "release-key"}},
	{Alert{Kind: KindEmergencyRespondersChanged, Subject: "emergency/responders", Detail: anaSubject + " replaced the emergency responder list with: " + benSubject + ", " + anaSubject + "."}, []string{"Ana Lopez", "Ben Okafor"}},
	{Alert{Kind: KindSessionRiskAlert, Subject: "ssh/web-01", RecordingPath: "/admin/access?session=" + sessionID, Detail: benSubject + " ran rm on ssh/web-01 in privileged session " + sessionID + ", matching command rule r1."}, []string{"Ben Okafor", "of " + anaSubject + " · Ana Lopez"}},
	{Alert{Kind: KindRecordingIncomplete, Subject: "session/" + sessionID, RecordingPath: "/admin/access?session=" + sessionID}, []string{"session of " + anaSubject + " · Ana Lopez <ana@example.com> on ssh/web-01"}},
	{Alert{Kind: KindCheckoutRotationBlocked, Subject: "postgres/orders", Detail: "The check-out of postgres/orders, shown to " + anaSubject + ", has ended (check-out " + noRecordID + ")."}, []string{"Ana Lopez", "postgres/orders"}},
	{Alert{Kind: KindSessionAccountRotationBlocked, Subject: "ssh/web-01", Detail: "A web console session to ssh/web-01 ended (session " + sessionID + ")."}, []string{"of " + anaSubject + " · Ana Lopez"}},
	{Alert{Kind: KindCAHorizon, Subject: "Example Root CA"}, []string{"Example Root CA"}},
	{Alert{Kind: KindCAValidityCompression, Subject: "Example Issuing CA"}, []string{"Example Issuing CA"}},
	{Alert{Kind: KindRevocationHealth, CertificateID: certID, Subject: "shop.example.com", EndpointAddress: "http://crl.example.com"}, []string{"shop.example.com"}},
	{Alert{Kind: KindEndpointVerificationFailed, IdentityID: identityID, Subject: "shop.example.com", Detail: "Open /identities?identity=" + identityID + "."}, []string{"shop.example.com"}},
	{Alert{Kind: KindEndpointUnreachable, Subject: "shop.example.com:443"}, []string{"shop.example.com:443"}},
	{Alert{Kind: KindOwnershipReattestation, OwnerName: "Payments team", Detail: "Check the record, or run: trstctl-cli owners attest " + noRecordID}, []string{"trstctl-cli owners attest " + noRecordID}},
	{Alert{Kind: KindOwnershipHandoff, Detail: "2 stale NHI(s) were handed to you (leaver): " + identityID + ", " + certID + "."}, []string{"shop.example.com", "api.example.com and 1 more name"}},
	{Alert{Kind: KindOwnershipRoleRequest, Detail: anaSubject + " named you responsible for shop.example.com."}, []string{"Ana Lopez"}},
	{Alert{Kind: KindSitesHandedOver, Detail: anaSubject + " handed over 2 sites of Payments to Platform."}, []string{"Ana Lopez"}},
	{Alert{Kind: KindSignInChanged, Subject: "The sign-in of your organization", Detail: anaSubject + " switched on another way to sign in."}, []string{"Ana Lopez"}},
	{Alert{Kind: KindProviderAccess, Detail: "Your provider (Northwind) made an access token for " + anaSubject + " on its host."}, []string{"Ana Lopez"}},
	{Alert{Kind: KindComplianceReportReady, Subject: "Monthly pack", Detail: "Signed. Download it with GET /api/v1/compliance/report-runs/" + noRecordID + "/artifact.",
		Report: &AlertReport{RunID: noRecordID, DownloadPath: "/api/v1/compliance/report-runs/" + noRecordID + "/artifact"}}, []string{"trstctl-cli compliance report-runs download " + noRecordID}},
	{Alert{Kind: KindRestoreDrillFailed, Subject: "restore drill failed"}, []string{"restore drill"}},
	{Alert{Kind: KindRestoreDrillSkipped, Subject: "restore drill skipped"}, []string{"restore drill"}},
	{Alert{Kind: KindRestoreDrillObjective, Subject: "restore drill over its objective"}, []string{"restore drill"}},
	{Alert{Kind: KindUrgentRisk, Subject: "Scan \"office\" found 1 urgent risk", Detail: "1 of 1 are critical.\n1. web-01: weak key."}, []string{"office"}},
	{Alert{Kind: KindHoneyTokenTriggered, Subject: "payroll-backup-key", Detail: "Decoy credential used; inspect honeytoken " + decoyID + " at placement vault."}, []string{"payroll-backup-key"}},
	{Alert{Kind: KindHoneyTokenWatchGap, Subject: "payroll-backup-key", Detail: "trstctl cannot watch decoy " + decoyID + " at placement vault."}, []string{"payroll-backup-key"}},
	{Alert{Kind: KindEndpointContainmentFailed, IdentityID: identityID, Subject: "web-01"}, []string{"web-01", "[identity shop.example.com]"}},
	{Alert{Kind: KindAgentResultNotRecorded, Subject: "web-01"}, []string{"web-01"}},
	{Alert{Kind: KindHeldKeyNotProven, Subject: "web-01"}, []string{"web-01"}},
	{Alert{Kind: KindAgentKeyReused, Subject: "web-01"}, []string{"web-01"}},
	{Alert{Kind: KindAgentOffline, Subject: "web-01"}, []string{"web-01"}},
	{Alert{Kind: KindValidationRecordLeft, Subject: "_acme-challenge.example.com"}, []string{"_acme-challenge"}},
	{Alert{Kind: KindScopedSyncDeliveryFailed, Subject: "api-key at aws"}, []string{"api-key"}},
	{Alert{Kind: KindSecretChangedOutside, Subject: "api-key at aws"}, []string{"api-key"}},
	{Alert{Kind: KindTargetRefuses, Subject: "aws account"}, []string{"aws account"}},
	{Alert{Kind: KindBillingSyncHeld, Subject: "billing target stripe"}, []string{"stripe"}},
	{Alert{Kind: KindBillingSyncFailed, Subject: "billing target stripe"}, []string{"stripe"}},
	{Alert{Kind: KindPSATicketFailed, Subject: "PSA target halo", Detail: "The PSA ticket operation open for certificate:" + certID + " failed: refused"}, []string{"api.example.com"}},
	{Alert{Kind: KindCMDBConflict, CertificateID: certID, Subject: "shop.example.com"}, []string{"shop.example.com"}},
	{Alert{Kind: KindChannelFailing, Subject: "A notification channel does not deliver"}, []string{"channel"}},
	{Alert{Kind: KindAccessReviewWaiting, Subject: "Yearly review", Detail: "Yearly review: 4 rows wait for you until 2027-01-31. " + anaSubject + " started it."}, []string{"4 rows wait for you", "Ana Lopez"}},
	{Alert{Kind: KindCaseHoldEnded, Subject: "A legal hold was ended", Detail: "A legal hold that one of your access cases relies on was ended outside the case. Open Access cases."}, []string{"access cases"}},
	{Alert{Kind: KindPolicyDrift, Subject: "web servers", Detail: "The certificate rule web servers was changed by " + anaSubject + "."}, []string{"web servers", "Ana Lopez"}},
}

var anyUUID = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

// prose is a message without its links and commands, which need the IDs.
func prose(text string) string {
	text = regexp.MustCompile(`(https://|trstctl-cli )[^\n—]*`).ReplaceAllString(text, "")
	return text
}

func TestNoMessageNamesAThingByItsIDAlone(t *testing.T) {
	covered := map[string]bool{}
	for _, row := range alertsByKind {
		covered[row.alert.Kind] = true
		for _, channel := range []string{"email", "slack", "msteams", "webhook"} {
			text := FormatMessage(deliver(t, channel, row.alert, true))
			for _, want := range row.says {
				if !strings.Contains(text, want) {
					t.Errorf("%s by %s lacks %q:\n%s", row.alert.Kind, channel, want, text)
				}
			}
			// An ID that no record names stays only behind the word for what it is.
			// A person stands as their ID with the name behind it; neither alone.
			left := strings.NewReplacer("(check-out "+noRecordID+")", "", anaSubject+" · ", "", benSubject+" · ", "").Replace(prose(text))
			if id := anyUUID.FindString(left); id != "" {
				t.Errorf("%s by %s shows %s without a name:\n%s", row.alert.Kind, channel, id, text)
			}
			if strings.Contains(left, benSubject) {
				t.Errorf("%s by %s shows a sign-in ID without a name:\n%s", row.alert.Kind, channel, text)
			}
			if !strings.Contains(text, publicOrigin+"/") && row.alert.Kind != KindComplianceReportReady {
				t.Errorf("%s by %s leads to no page:\n%s", row.alert.Kind, channel, text)
			}
		}
	}
	file, err := parser.ParseFile(token.NewFileSet(), "notify.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok || len(spec.Names) != 1 || !strings.HasPrefix(spec.Names[0].Name, "Kind") || len(spec.Values) != 1 {
			return true
		}
		kind, err := strconv.Unquote(spec.Values[0].(*ast.BasicLit).Value)
		if err == nil && !covered[kind] {
			t.Errorf("%s has no row here: say what its reader gets to see", spec.Names[0].Name)
		}
		return true
	})
}

func TestNamesOfPeopleGoOnlyToThoseWhoMaySeeThem(t *testing.T) {
	approval := Alert{Kind: KindApprovalRequest, OperationID: "approval-" + requestID, Detail: anaSubject + " asks to revoke\nCertificate: " + identityID}
	for _, channel := range []string{"pagerduty", "opsgenie", "servicenow", "jira", "siem", "sms"} {
		text := FormatMessage(deliver(t, channel, approval, true))
		if strings.Contains(text, "Ana Lopez") || !strings.Contains(text, "shop.example.com") {
			t.Errorf("%s gets a person's name or no thing's name:\n%s", channel, text)
		}
	}
	to := approval
	to.Recipient = &AlertRecipient{Kind: "approver", Subject: benSubject, Email: "ben@example.com"}
	if text := FormatMessage(deliver(t, "email", to, false)); strings.Contains(text, "Ana Lopez") || !strings.Contains(text, anaSubject) {
		t.Errorf("a person without the right to see people got a name:\n%s", text)
	}
	if text := FormatMessage(deliver(t, "email", to, true)); !strings.Contains(text, "Ana Lopez") {
		t.Errorf("a person who may see people got no name:\n%s", text)
	}
	// A webhook is read by programs too: it keeps the ID behind each name.
	refs := deliver(t, "webhook", approval, true).References
	if len(refs) != 2 {
		t.Errorf("references = %+v", refs)
	}
	// A person who was erased has no name any more; the message holds what the record holds.
	erased := Alert{Kind: KindCompromiseDeclared, Detail: "erased:0f3a91c2b7aa revoked shop.example.com."}
	if text := FormatMessage(deliver(t, "slack", erased, true)); !strings.Contains(text, "erased:0f3a91c2b7aa revoked") {
		t.Errorf("erased: %s", text)
	}
}

func TestAMessageWithoutAPublicAddressSaysWhereToLook(t *testing.T) {
	d := NewDispatcher()
	got := d.wordings(context.Background(), Alert{Kind: KindAgentOffline, Subject: "web-01"}).own
	if !strings.HasSuffix(FormatMessage(got), "in the console, open Agents") {
		t.Errorf("got %q", FormatMessage(got))
	}
	got = d.wordings(context.Background(), Alert{Kind: KindDeliveryFailed, Detail: "See /identities?identity=" + identityID + "."}).own
	if text := FormatMessage(got); !strings.Contains(text, "See the Machine identities page of the console.") {
		t.Errorf("got %q", text)
	}
}
