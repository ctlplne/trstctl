// SPDX-License-Identifier: LicenseRef-trstctl-Commercial

package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

// grantedBeforeDirectory is a directory that already holds grants for one identity-provider
// subject.
type grantedBeforeDirectory struct {
	OperatorAccessStore
	subject string
}

func (g grantedBeforeDirectory) HoldsDelegations(_ context.Context, id string) (bool, error) {
	return id == g.subject, nil
}

// Switching the directory on keeps a person's grants: the account that the identity provider
// pushes for a subject who holds grants keeps that subject as its identifier, which the grants
// and every later sign-in name.
func TestSCIMAccountOfAGrantHolderKeepsItsIdentifier(t *testing.T) {
	store := newAUD58AccessStore()
	s := newA221SCIM(t, grantedBeforeDirectory{OperatorAccessStore: store, subject: "idp-subject-omar"},
		&aud58MutationSink{store: store}, func() time.Time { return time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) })
	create := func(externalID, userName string) string {
		rec := s.call(http.MethodPost, "/provider/scim/v2/Users",
			`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"`+externalID+`","userName":"`+userName+`","active":true}`)
		if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
			t.Fatalf("create %s = %d %s", userName, rec.Code, rec.Body.String())
		}
		var out struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.ID
	}
	if id := create("idp-subject-omar", "omar@msp.example"); id != "idp-subject-omar" {
		t.Fatalf("the grant holder's account is %q, so their grants no longer name them", id)
	}
	if id := create("idp-subject-new", "new@msp.example"); id == "idp-subject-new" {
		t.Fatal("an account without grants took the subject as its identifier")
	}
}
