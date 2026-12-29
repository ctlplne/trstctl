// SPDX-License-Identifier: BUSL-1.1

package email

import (
	"testing"

	"trstctl.com/trstctl/internal/notify"
)

// The mail that asks for a confirmation names the record in its subject and the page in its body.
func TestOwnerConfirmationMailNamesTheRecordAndThePage(t *testing.T) {
	subject := messageSubject(notify.Alert{Kind: notify.KindOwnershipReattestation, OwnerName: "payments production",
		Detail: "The confirmation of the application and environment of this owner record ends on 2027-03-24 21:18 UTC."})
	if want := "An owner record needs a confirmation: payments production"; subject != want {
		t.Errorf("subject = %q, want %q", subject, want)
	}
	if path, _ := consolePath(notify.KindOwnershipReattestation); path != "/owners" {
		t.Errorf("the mail opens %q, want the Owners page", path)
	}
}
