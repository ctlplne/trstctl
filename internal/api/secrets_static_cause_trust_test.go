// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/crypto/dbdsn"
	"trstctl.com/trstctl/internal/store"
)

// A provider whose certificate is not trusted says so, not only that it is
// unreachable, and the delivery keeps that closed cause for the lease and the
// rotation alike.
func TestStaticRotationCauseNamesAnUntrustedCertificate(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	answer, err := http.Get(server.URL) // the default client does not know the server's authority
	if err == nil {
		_ = answer.Body.Close()
		t.Fatal("the default client trusts a self-signed server")
	}
	untrusted := fmt.Errorf("connect: %w", err)
	if got := staticRotationClassOf(untrusted); got != store.StaticRotationClassUntrusted {
		t.Fatalf("class = %q, want the untrusted certificate class", got)
	}
	tagged := TagTargetCause(untrusted)
	var classified interface{ SafeDeliveryClass() string }
	if !asClassified(tagged, &classified) || classified.SafeDeliveryClass() != store.StaticRotationClassUntrusted {
		t.Fatalf("the tagged error does not carry the class: %v", tagged)
	}
	if store.StaticRotationCauseOfClass(store.StaticRotationClassUntrusted) != "target_certificate_untrusted" {
		t.Fatal("the public cause of the class is wrong")
	}
	if store.StaticRotationCauseOfClass(store.StaticRotationClassAwaitingApproval) != "awaiting_approval" {
		t.Fatal("the awaiting-approval class has no public cause")
	}
}

func asClassified(err error, target *interface{ SafeDeliveryClass() string }) bool {
	for err != nil {
		if c, ok := err.(interface{ SafeDeliveryClass() string }); ok {
			*target = c
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

// A connection string whose CA file the server does not read is refused with
// the trust error; the delivery names it as an untrusted certificate, not as a
// failure with no reason.
func TestStaticRotationCauseNamesAMissingCAFile(t *testing.T) {
	err := fmt.Errorf("sign in: %w", dbdsn.ErrTrust)
	if got := staticRotationClassOf(err); got != store.StaticRotationClassUntrusted {
		t.Fatalf("class = %q, want the untrusted certificate class", got)
	}
}
