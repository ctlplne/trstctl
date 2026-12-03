// SPDX-License-Identifier: BUSL-1.1

package samlsp

import (
	"strings"
	"testing"
	"time"
)

// C0409: an IdP-signed assertion with no bearer SubjectConfirmation, or with no
// (or a foreign) AudienceRestriction, is refused; the complete one is accepted.
func TestC0409AssertionRequiresBearerConfirmationAndAudience(t *testing.T) {
	sp, idp := cr651SP(t)
	now := time.Now()
	nameID := `<saml:NameID Format="` + cr651EmailFmt + `">alice@example.test</saml:NameID>`
	subject := cr651Subject(now, nameID)
	conditions := cr651Conditions(now)
	if a, p, err := cr651Verify(sp, cr651SignedACSRequest(t, idp, cr651Assertion(idp.entityID, subject, conditions, now), now)); p != nil || err != nil || a.Subject != "alice@example.test" {
		t.Fatalf("complete assertion = %+v, %v, %v", a, err, p)
	}
	bareSubject := `<saml:Subject>` + nameID + `</saml:Subject>`
	holderOfKey := strings.Replace(subject, "cm:bearer", "cm:holder-of-key", 1)
	noAudience := `<saml:Conditions NotBefore="` + cr651Time(now.Add(-time.Minute)) + `" NotOnOrAfter="` + cr651Time(now.Add(5*time.Minute)) + `"/>`
	twoAudiences := strings.Replace(conditions, `</saml:AudienceRestriction>`,
		`</saml:AudienceRestriction><saml:AudienceRestriction><saml:Audience>https://other.example.test/sp</saml:Audience></saml:AudienceRestriction>`, 1)
	for name, assertion := range map[string]string{
		"no SubjectConfirmation":         cr651Assertion(idp.entityID, bareSubject, conditions, now),
		"non-bearer SubjectConfirmation": cr651Assertion(idp.entityID, holderOfKey, conditions, now),
		"no AudienceRestriction":         cr651Assertion(idp.entityID, subject, noAudience, now),
		"one restriction names another":  cr651Assertion(idp.entityID, subject, twoAudiences, now),
	} {
		t.Run(name, func(t *testing.T) {
			a, p, err := cr651Verify(sp, cr651SignedACSRequest(t, idp, assertion, now))
			if p != nil || err == nil {
				t.Fatalf("%s accepted: %+v, %v, %v", name, a, err, p)
			}
		})
	}
}
