// SPDX-License-Identifier: BUSL-1.1

package digicert_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/ca/digicert"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

func TestAccountReaderUsesStableOrdersAndDownloadedCertificates(t *testing.T) {
	makeLeaf := func(name string) []byte {
		t.Helper()
		leaf, err := mtls.SelfSignedServerCert([]string{name}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return leaf.TrustPEM
	}
	original, successor, other := makeLeaf("orders.example.test"), makeLeaf("orders.example.test"), makeLeaf("billing.example.test")
	credential := t.Name()
	var generation atomic.Int32
	account := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("X-DC-DEVKEY") != credential {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path == "/services/v2/order/certificate" {
			query := r.URL.Query()
			if query.Get("filters[status]") != "issued" || query.Get("sort") != "order_id" || query.Get("limit") == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			offset, err := strconv.Atoi(query.Get("offset"))
			if err != nil || offset < 0 || offset > 1 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			total, orderID, certID := 2, 10+offset, 101+offset
			switch generation.Load() {
			case 1:
				total, certID = 1, 103
			case 2:
				if offset == 1 {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
			case 3:
				if offset == 1 {
					total = 3
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"page": map[string]int{"offset": offset, "total": total},
				"orders": []any{map[string]any{"id": orderID, "status": "issued", "certificate": map[string]int{"id": certID}}}})
			return
		}
		switch r.URL.Path {
		case "/services/v2/certificate/101/download/format/pem_all":
			_, _ = w.Write(original)
		case "/services/v2/certificate/102/download/format/pem_all":
			_, _ = w.Write(other)
		case "/services/v2/certificate/103/download/format/pem_all":
			_, _ = w.Write(successor)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(account.Close)
	read := func() ([]digicert.AccountCertificate, error) {
		return digicert.ReadIssuedOrders(t.Context(), account.URL, []byte(credential), account.Client())
	}
	first, err := read()
	if err != nil || len(first) != 2 || first[0].OrderID != 10 || first[1].OrderID != 11 {
		t.Fatalf("first read: %d certificates, err %v", len(first), err)
	}
	generation.Store(1)
	second, err := read()
	expected, inspectErr := certinfo.Inspect(successor)
	if err != nil || inspectErr != nil || len(second) != 1 || second[0].OrderID != first[0].OrderID ||
		second[0].CertificateID != 103 || second[0].Info.SHA256Fingerprint != expected.SHA256Fingerprint ||
		second[0].Info.SHA256Fingerprint == first[0].Info.SHA256Fingerprint {
		t.Fatalf("repeat read did not return the replacement at the same order: %d records, err %v", len(second), err)
	}
	for _, g := range []int32{2, 3} {
		generation.Store(g)
		partial, err := read()
		if err == nil || partial != nil || strings.Contains(fmt.Sprint(err), credential) {
			t.Fatalf("incomplete account pass %d returned %d certificates or exposed the credential", g, len(partial))
		}
	}
}
