// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/store"
)

// Start again as a reader who has only the inventory ID, without the
// original approval, request key or issuing session.
func checkSavedCertificateDownload(t *testing.T, h *servedHarness, id, serial string) {
	t.Helper()
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "inventory-reader-"+id, "certs:read")
	path := "/api/v1/certificates/" + id
	for _, query := range []string{"", "?include_public_chain=false"} {
		code, body := secretsReq(t, h, http.MethodGet, path+query, reader, nil)
		var metadata struct {
			State string `json:"public_chain_state"`
		}
		if code != http.StatusOK || json.Unmarshal(body, &metadata) != nil || metadata.State != "chain" ||
			bytes.Contains(body, []byte("BEGIN CERTIFICATE")) || bytes.Contains(body, []byte(`"certificate_pem"`)) {
			t.Fatalf("metadata read returned HTTP %d or included certificate bytes", code)
		}
	}
	code, body := secretsReq(t, h, http.MethodGet, path+"?include_public_chain=true", reader, nil)
	var detail struct {
		ID, Serial, Fingerprint string
		PEM                     string `json:"certificate_pem"`
		State                   string `json:"public_chain_state"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &detail) != nil || detail.ID != id || detail.Serial != store.DisplaySerial(serial) || detail.PEM == "" {
		t.Fatalf("later download by ID returned HTTP %d, identity match=%t, serial match=%t, PEM present=%t", code, detail.ID == id, detail.Serial == store.DisplaySerial(serial), detail.PEM != "")
	}
	stored, err := h.store.GetCertificate(t.Context(), h.tenant, id)
	if err != nil {
		t.Fatal(err)
	}
	chain := []byte(detail.PEM)
	if detail.State != "chain" || bytes.Count(chain, []byte("-----BEGIN CERTIFICATE-----")) != 2 || !bytes.Equal(chain, stored.CertificatePEM) {
		t.Fatalf("expected both public blocks saved at signing, state=%q", detail.State)
	}
	leaf, err := certinfo.LeafDER(chain)
	if err != nil || !bytes.Equal(leaf, stored.CertificateDER) {
		t.Fatal("downloaded leaf differs from the retained certificate")
	}
	info, err := certinfo.Inspect(leaf)
	if err != nil || store.DisplaySerial(info.SerialNumber) != store.DisplaySerial(serial) || info.SHA256Fingerprint != detail.Fingerprint || info.SHA256Fingerprint != stored.Fingerprint {
		t.Fatal("downloaded certificate does not match the selected serial and fingerprint")
	}
	for _, query := range []string{"?include_public_chain=invalid", "?include_public_chain=true&include_public_chain=false"} {
		code, body = secretsReq(t, h, http.MethodGet, path+query, reader, nil)
		if code != http.StatusBadRequest || bytes.Contains(body, []byte("BEGIN CERTIFICATE")) {
			t.Fatalf("ambiguous download option returned HTTP %d or exposed certificate data", code)
		}
	}
}

func checkObservedCertificateDownload(t *testing.T, h *servedHarness, id string) {
	t.Helper()
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "inventory-observer", "certs:read")
	path := "/api/v1/certificates/" + id
	code, body := secretsReq(t, h, http.MethodGet, path, reader, nil)
	var metadata struct {
		ID    string `json:"id"`
		Held  bool   `json:"certificate_bytes_held"`
		State string `json:"public_chain_state"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &metadata) != nil || metadata.ID != id || !metadata.Held || metadata.State != "unavailable" {
		t.Fatalf("observed certificate read returned HTTP %d, held=%t state=%q", code, metadata.Held, metadata.State)
	}
	code, body = secretsReq(t, h, http.MethodGet, path+"?include_public_chain=true", reader, nil)
	if code != http.StatusConflict || bytes.Contains(body, []byte("BEGIN CERTIFICATE")) {
		t.Fatalf("expected no issuance copy for a same-name import, got HTTP %d", code)
	}
}
