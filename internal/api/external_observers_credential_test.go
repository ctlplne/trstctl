// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"errors"
	"strings"
	"testing"
)

// A credential_ref that is not a stored-secret reference is refused with the form
// that is accepted, so a person who typed the secret itself or an environment
// name sees what to enter instead.
func TestObserverCredentialRefRefusalNamesTheAcceptedForm(t *testing.T) {
	for _, ref := range []string{"hmac-key", "env:OBSERVER_KEY", "https://vault.example/secret", "secret://", "secret://a/../b"} {
		err := requireObserverCredentialRef(ref)
		var api *apiError
		if !errors.As(err, &api) || api.status != 400 {
			t.Fatalf("%q: error = %v, want a 400", ref, err)
		}
		if !strings.Contains(err.Error(), "secret://name") || !strings.Contains(err.Error(), "secret://folder/name") {
			t.Fatalf("%q: message %q does not show the accepted form", ref, err.Error())
		}
	}
	for _, ref := range []string{"", "  ", "secret://observers/events-key", "secret://observers/events-key?version=2"} {
		if err := requireObserverCredentialRef(ref); err != nil {
			t.Fatalf("%q: %v", ref, err)
		}
	}
}
