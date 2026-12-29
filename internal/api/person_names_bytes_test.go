// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/assurance"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/store"
)

// namedAnswer is what a caller who may read people gets for body, with everybody known.
func namedAnswer(t *testing.T, a *API, schema string, body []byte) []byte {
	t.Helper()
	fields, err := a.personFields(a.spec.Components.Schemas[schema], body)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	for _, f := range fields {
		for _, subject := range f.subjects {
			names[subject] = "Priya Raman <priya.raman@example.com>"
		}
	}
	out, err := withNamesAt(body, fields, names)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A signed record is what an auditor saves and checks offline. It verifies as the server
// answers it to somebody who may read people.
func TestASignedRecordStaysAsItWasSigned(t *testing.T) {
	key, err := jose.GenerateRSASigningKey("audit-export")
	if err != nil {
		t.Fatal(err)
	}
	record := assurance.Build(assurance.Inputs{TenantID: "tenant", Now: time.Now(),
		Evidence: store.CredentialEvidence{Certificate: store.Certificate{ID: "cert-1", Fingerprint: "fp-1", Subject: "CN=svc", Status: "active", Source: "issued"}}})
	record.Issuance.Approval = &assurance.Approval{RequestID: "r1", Requester: "00u1a2b3c4", RequiredApprovals: 1}
	signed, err := assurance.Sign(key, record)
	if err != nil {
		t.Fatal(err)
	}
	document, err := json.Marshal(assuranceAnswer{Signed: signed, Requester: "00u1a2b3c4"})
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := key.PublicJWKS()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := jose.ParseJWKSet(jwks)
	if err != nil {
		t.Fatal(err)
	}
	a := New(nil, nil, nil)
	answered := namedAnswer(t, a, "CertificateAssuranceRecord", document)
	if !bytes.Contains(answered, []byte(`"requester_person"`)) {
		t.Errorf("the name is not beside the record: %s", answered)
	}
	if _, err := assurance.Verify(answered, keys); err != nil {
		t.Errorf("the genuine record, saved by somebody who may read people: %v", err)
	}
	other := bytes.Replace(document, []byte(`"requester":"00u1a2b3c4"}`), []byte(`"requester":"somebody else"}`), 1)
	if _, err := assurance.Verify(other, keys); err == nil || !strings.Contains(err.Error(), "requester beside the record differs") {
		t.Errorf("another requester beside the record: %v", err)
	}
	// A file saved while the name was written into the record says what to take out.
	before := bytes.Replace(document, []byte(`"requester":"00u1a2b3c4",`), []byte(`"requester":"00u1a2b3c4","requester_person":"Priya Raman",`), 1)
	if _, err := assurance.Verify(before, keys); err == nil || !strings.Contains(err.Error(), `"requester_person"`) || !strings.Contains(err.Error(), "take that line out") {
		t.Errorf("a record with an added name: %v", err)
	}
}

// signedBesideNames are answers that hold a signature and name people outside what it signs.
var signedBesideNames = map[string]bool{
	"CertificateAssuranceRecord":     true, // the envelope repeats who asked, outside the signed record
	"PAMServiceDependentScan":        true, // the agent signs its receipt, not who queued the scan
	"PAMWindowsLocalAccountScan":     true, // the same
	"PAMWindowsLocalAccountScanList": true,
}

// No answer that carries a signature over one of its own parts has a name written into that
// part, whatever the operation.
func TestNoSignedPartOfAnAnswerGetsAName(t *testing.T) {
	a := New(nil, nil, nil)
	schemas := a.spec.Components.Schemas
	signatures := []string{"signature", "signed_record", "signature_base64", "receipt_signature_base64", "jws", "signed"}
	seen := map[*Schema]bool{}
	for name, schema := range schemas {
		visitSchema(schema, schemas, seen, func(s *Schema) {
			if !slices.ContainsFunc(signatures, func(field string) bool { return s.Properties[field] != nil }) {
				return
			}
			visitSchema(s, schemas, map[*Schema]bool{}, func(part *Schema) {
				if part != s && part.namesField != "" && !signedBesideNames[name] {
					t.Errorf("%s: a signed answer can get the field %s written into a part of it", name, part.namesField)
				}
			})
		})
	}
}

// The step that adds names leaves every other byte of an answer as it is: it decodes no
// value beside the IDs of people, so a new key or a leased password is never a string.
func TestNamesAreWrittenIntoTheBytesOfAnAnswer(t *testing.T) {
	a := New(nil, nil, nil)
	body := []byte(`{"token": "se\u0063ret<&>", "subject" : "u-1","x":[1.50,{"subject":"keep"}]}` + "\n")
	got := namedAnswer(t, a, "APITokenCreateResponse", body)
	if a.spec.Components.Schemas["APITokenCreateResponse"] == nil {
		t.Fatal("no such schema")
	}
	at := bytes.LastIndexByte(body, '}')
	if !bytes.HasPrefix(got, body[:at]) || !bytes.HasSuffix(got, body[at:]) || !bytes.Contains(got, []byte(`,"subject_person":`)) {
		t.Errorf("answer = %s", got)
	}
}

// Answers that can carry a new key, a password or a stored secret. The step that adds names
// works on their bytes, and no step that decodes a whole answer touches them.
const answersWithSecrets = "createAPIToken createOwnAPIKey createEnrollmentToken createHoneyToken createAWSHoneyToken " +
	"createShare createSlackLinkCode redeemShare getSecret getSecretVersion issueAccessRun issueEphemeralAPIKey " +
	"issueDynamicSecretLease renewDynamicSecretLease revokeDynamicSecretLease getDynamicSecretLease issuePKISecret " +
	"issueKMIPClientEnrollment registerKMIPClient machineLogin revealPAMCheckout openPAMEmergencyCheckout"

// answersThatOnlyLookIt have a field named like a secret that holds none.
const answersThatOnlyLookIt = "listAccessCampaigns createAccessCampaign stopAccessCampaign listPAMCheckouts getPAMCheckout " +
	"checkInPAMCheckout runPAMQuery listPAMTargets registerPAMTarget getPAMTarget updatePAMTarget disablePAMTarget " +
	"setPAMTargetFolder checkPAMTargetHealth preflightACMEDNS01 exportAudit listCapabilities " +
	"getCertificateAssuranceRecord getCertificateKeyAttestation listCMDBSyncInstances createCMDBSyncInstance " +
	"removeCMDBSyncInstance getCMDBSyncInstance updateCMDBSyncInstance setCMDBSyncCredential disableCMDBSyncInstance " +
	"enableCMDBSyncInstance syncCMDBSyncInstance listEstateConflicts decideEstateConflict getEstatePicture graphReachers " +
	"previewInstallationCheck getUpgradePreflight modernizeADCSTemplate previewADCSTemplateModernize " +
	"previewPrivacySubjectErasure exportPrivacySubject createProfile restoreProfileVersion listRehearsalScenarios " +
	"saveRehearsalScenario getRehearsalScenario reviseRehearsalScenario submitCertificateTransparency getAWSHoneyToken " +
	"rearmAWSHoneyToken retireAWSHoneyToken explainSecretProjectMemberAccess previewSwitchingWave"

func TestEveryAnswerThatCanCarryASecretIsNamed(t *testing.T) {
	looksSecret := regexp.MustCompile(`^(token|secret|password|private_key|key_pem|value|values|credential|secret_access_key|account_secret|enrollment_token|code|recovery_codes)$`)
	a := New(nil, nil, nil)
	schemas := a.spec.Components.Schemas
	secrets := strings.Fields(answersWithSecrets)
	others := strings.Fields(answersThatOnlyLookIt)
	for _, r := range a.routes() {
		found := false
		visitSchema(schemas[r.resSchema], schemas, map[*Schema]bool{}, func(s *Schema) {
			for name, property := range s.Properties {
				found = found || looksSecret.MatchString(name) && (property.Type == "string" || property.Type == "object" || property.Type == "")
			}
		})
		if found && !slices.Contains(secrets, r.opID) && !slices.Contains(others, r.opID) {
			t.Errorf("%s (%s %s) can carry a secret: say so in answersWithSecrets, or why not", r.opID, r.method, r.path)
		}
		if slices.Contains(secrets, r.opID) && answersCarryRevisions(r.resSchema, schemas) {
			t.Errorf("%s carries a secret, and the step that adds revisions decodes the whole answer", r.opID)
		}
	}
}
