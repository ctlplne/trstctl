// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/store"
)

// POST /api/v1/ca/authorities/imported with a signer_handle the isolated signer
// holds no key under answered 500 with the signer's gRPC NotFound in the log.
func TestSignerHandleLookupErrorIsAClientConflictNotAGRPCString(t *testing.T) {
	err := signerHandleLookupError(status.Error(codes.NotFound, "unknown key handle"))
	if !errors.Is(err, api.ErrCAHierarchyConflict) {
		t.Fatalf("unknown handle = %v; want the CA hierarchy conflict (409)", err)
	}
	for _, leak := range []string{"rpc error", "NotFound", "unknown key handle"} {
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("the signer's gRPC text reaches the client: %v", err)
		}
	}
	if !strings.Contains(err.Error(), "signer_handle") {
		t.Fatalf("the answer does not name the field: %v", err)
	}
	other := status.Error(codes.Unavailable, "signer down")
	if got := signerHandleLookupError(other); got != other {
		t.Fatalf("an unrelated signer error was rewritten: %v", got)
	}
}

// The document types an authority's two name lists as non-nullable arrays.
func TestAuthorityResponseListsAreEmptyArraysNotNull(t *testing.T) {
	raw, err := json.Marshal(authorityResponse(store.CAAuthority{ID: "id", CertificatePEM: "not a certificate"}))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"extended_key_usages", "permitted_dns_names"} {
		if list, ok := fields[key].([]any); !ok || len(list) != 0 {
			t.Errorf("%s = %v in %s; want []", key, fields[key], raw)
		}
	}
}
