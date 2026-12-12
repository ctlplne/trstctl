// SPDX-License-Identifier: BUSL-1.1
package switchkit

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// readExportFields consumes the remainder of an open object. Retain only
// fields used by this import and reject conflicting spellings by repetition.
func readExportFields(dec *json.Decoder, keep ...string) (map[string]json.RawMessage, error) {
	fields := make(map[string]json.RawMessage)
	for count := 0; dec.More(); count++ {
		if count >= MaxFieldsPerRow {
			return nil, fmt.Errorf("export object has more than %d fields", MaxFieldsPerRow)
		}
		key, err := dec.Token()
		if err != nil {
			return nil, err
		}
		name, ok := key.(string)
		if !ok {
			return nil, errors.New("export object requires named fields")
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		if !slices.Contains(keep, name) {
			continue
		}
		if _, exists := fields[name]; exists {
			return nil, fmt.Errorf("repeated %s field", name)
		}
		fields[name] = raw
	}
	end, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if end != json.Delim('}') {
		return nil, errors.New("incomplete export object")
	}
	return fields, nil
}

func parseExportObject(dec *json.Decoder, columnMap map[string]string) ([]Row, error) {
	fields, err := readExportFields(dec, "certificates", "production", "staging", "count", "results", "next", "previous")
	if err != nil {
		return nil, err
	}
	if raw, ok := fields["certificates"]; ok {
		if fields["production"] != nil || fields["staging"] != nil || fields["results"] != nil {
			return nil, errors.New("ambiguous certificate export; supply one export format per file")
		}
		if bytes.Equal(raw, []byte("null")) {
			return nil, nil
		}
		list := json.NewDecoder(bytes.NewReader(raw))
		if start, err := list.Token(); err != nil || start != json.Delim('[') {
			return nil, errors.New("certificates must be an array")
		}
		return parseJSONArray(list, columnMap)
	}
	if fields["results"] != nil {
		if fields["production"] != nil || fields["staging"] != nil || len(columnMap) != 0 {
			return nil, errors.New("supply one Avi public certificate inventory without column mappings")
		}
		return parseAviCertificates(fields)
	}
	if fields["production"] == nil && fields["staging"] == nil {
		return nil, errors.New("unrecognized JSON certificate export; supply certificate rows, an Akamai CPS deployment list, or an Avi public certificate inventory")
	}
	if len(columnMap) != 0 {
		return nil, errors.New("remove the column mapping and preview again because the Akamai CPS deployment has named fields")
	}
	var rows []Row
	for _, network := range []string{"production", "staging"} {
		raw := fields[network]
		if raw == nil || bytes.Equal(raw, []byte("null")) {
			continue
		}
		rows, err = appendAkamaiDeployment(rows, network, raw)
		if err != nil {
			return nil, fmt.Errorf("reading the Akamai CPS %s deployment: %w", network, err)
		}
	}
	return rows, nil
}

func parseAviCertificates(fields map[string]json.RawMessage) ([]Row, error) {
	var count int
	if fields["count"] == nil || bytes.Equal(fields["count"], []byte("null")) || json.Unmarshal(fields["count"], &count) != nil || count < 0 {
		return nil, errors.New("the Avi certificate inventory requires a total count and public certificate results")
	}
	if count > MaxRows {
		return nil, tooManyRows()
	}
	for _, field := range []string{"previous", "next"} {
		raw := fields[field]
		if raw != nil && !bytes.Equal(raw, []byte("null")) && !bytes.Equal(raw, []byte(`""`)) {
			return nil, errors.New("the Avi response is one page; combine all public certificate results with the original total count and preview again")
		}
	}
	list := json.NewDecoder(bytes.NewReader(fields["results"]))
	if start, err := list.Token(); err != nil || start != json.Delim('[') {
		return nil, errors.New("the Avi results must be an array")
	}
	var rows []Row
	seen := make(map[string]bool)
	for list.More() {
		if len(rows) >= MaxRows {
			return nil, tooManyRows()
		}
		if start, err := list.Token(); err != nil || start != json.Delim('{') {
			return nil, errors.New("expected an Avi certificate object")
		}
		row, err := aviCertificateRow(list, len(rows)+1, seen)
		if err != nil {
			return nil, err
		}
		rows = append(rows, row)
	}
	if len(rows) != count {
		return nil, errors.New("the Avi result count differs from its total; collect every page of the same inventory and preview again")
	}
	return rows, nil
}

func aviCertificateRow(dec *json.Decoder, number int, seen map[string]bool) (Row, error) {
	fields, err := readExportFields(dec, "uuid", "type", "status", "certificate", "certificate_base64", "key", "key_passphrase", "enckey_base64", "dynamic_params", "ocsp_error_status")
	if err != nil {
		return Row{}, err
	}
	if raw := fields["uuid"]; raw != nil {
		var id string
		if json.Unmarshal(raw, &id) != nil || strings.TrimSpace(id) == "" || seen[id] {
			return Row{}, errors.New("the Avi public inventory has an empty or repeated object UUID; collect each page once")
		}
		seen[id] = true
	}
	for _, field := range []string{"key", "key_passphrase", "enckey_base64"} {
		raw := fields[field]
		if raw != nil && !bytes.Equal(raw, []byte("null")) && !bytes.Equal(raw, []byte(`""`)) {
			return Row{}, errors.New("export only the Avi public certificate fields; omit private and encrypted key material")
		}
	}
	if raw := fields["dynamic_params"]; raw != nil {
		var params []json.RawMessage
		if json.Unmarshal(raw, &params) != nil || len(params) != 0 {
			return Row{}, errors.New("omit Avi certificate management parameters from a public certificate export")
		}
	}
	var kind, status string
	if json.Unmarshal(fields["type"], &kind) != nil || !strings.HasPrefix(kind, "SSL_CERTIFICATE_TYPE_") {
		return Row{}, errors.New("expected an Avi SSLKeyAndCertificate record with its type")
	}
	row := Row{Number: number, Fields: map[string]string{"inventory_only": "true"}}
	if kind != "SSL_CERTIFICATE_TYPE_VIRTUALSERVICE" || (fields["status"] != nil && (json.Unmarshal(fields["status"], &status) != nil || status != "SSL_CERTIFICATE_FINISHED")) {
		row.Fields["certificate_status"] = "unrecognized"
	}
	// FINISHED describes issuance. The controller may also report that the
	// issuer has revoked the finished certificate or its issuing CA.
	var ocsp string
	if raw := fields["ocsp_error_status"]; raw != nil {
		if err := json.Unmarshal(raw, &ocsp); err != nil {
			return Row{}, errors.New("the Avi ocsp_error_status must be text")
		}
		switch ocsp {
		case "OCSP_ERR_CERTSTATUS_GOOD", "OCSP_ERR_CERTSTATUS_DISABLED":
		case "OCSP_ERR_CERTSTATUS_REVOKED", "OCSP_ERR_CERTSTATUS_ISSUER_REVOKED":
			row.Fields["certificate_status"] = "revoked"
		default:
			row.Fields["certificate_status"] = "unrecognized"
		}
	}
	if raw := fields["certificate"]; raw != nil && !bytes.Equal(raw, []byte("null")) {
		certificate, err := deploymentFields(raw, "certificate")
		if err != nil {
			return Row{}, err
		}
		rawLeaf := certificate["certificate"]
		var leaf string
		if rawLeaf != nil && json.Unmarshal(rawLeaf, &leaf) != nil {
			return Row{}, errors.New("the Avi public certificate must be text")
		}
		var encoded bool
		if flag := fields["certificate_base64"]; flag != nil && json.Unmarshal(flag, &encoded) != nil {
			return Row{}, errors.New("the Avi certificate_base64 must be a boolean")
		}
		if encoded && leaf != "" {
			if len(leaf) > base64.StdEncoding.EncodedLen(certinfo.MaxPublicCertificatePEMBytes) {
				return Row{}, errors.New("the Avi public certificate exceeds the size limit")
			}
			decoded, err := base64.StdEncoding.Strict().DecodeString(leaf)
			if err != nil {
				return Row{}, errors.New("the Avi public certificate has invalid base64")
			}
			if !bytes.HasPrefix(bytes.TrimSpace(decoded), []byte("-----BEGIN CERTIFICATE-----")) {
				decoded = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: decoded})
			}
			canonical, err := certinfo.CanonicalCertificatePEM(decoded)
			if err != nil {
				return Row{}, errors.New("the Avi encoded certificate must contain one public X.509 certificate")
			}
			leaf = string(canonical)
		}
		setPublicDeploymentLeaf(&row, leaf)
	}
	return row, nil
}

func deploymentFields(raw json.RawMessage, keep ...string) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if start, err := dec.Token(); err != nil || start != json.Delim('{') {
		return nil, errors.New("expected a deployment object")
	}
	return readExportFields(dec, keep...)
}

// The combined CPS response labels the serving network. A report from one
// unlabelled network cannot establish whether a certificate reached production.
func appendAkamaiDeployment(rows []Row, network string, raw json.RawMessage) ([]Row, error) {
	fields, err := deploymentFields(raw, "certificate", "primaryCertificate", "multiStackedCertificates")
	if err != nil {
		return nil, err
	}
	appendLeaf := func(raw json.RawMessage) error {
		if len(rows) >= MaxRows {
			return tooManyRows()
		}
		var leaf string
		if raw != nil {
			if err := json.Unmarshal(raw, &leaf); err != nil {
				return errors.New("expected public certificate text")
			}
		}
		row := Row{Number: len(rows) + 1, Fields: map[string]string{
			"inventory_only": "true", "source_deployment_target": "Akamai CPS " + network,
		}}
		setPublicDeploymentLeaf(&row, leaf)
		rows = append(rows, row)
		return nil
	}
	if legacy, ok := fields["certificate"]; ok {
		if len(fields) != 1 {
			return nil, errors.New("legacy and versioned certificate fields appear together")
		}
		if err := appendLeaf(legacy); err != nil {
			return nil, err
		}
		return rows, nil
	}
	if len(fields) == 0 {
		return nil, errors.New("deployment contains no recognized certificate fields")
	}
	if primary, ok := fields["primaryCertificate"]; ok && !bytes.Equal(primary, []byte("null")) {
		item, err := deploymentFields(primary, "certificate")
		if err != nil {
			return nil, err
		}
		if err := appendLeaf(item["certificate"]); err != nil {
			return nil, err
		}
	}
	secondary := fields["multiStackedCertificates"]
	if secondary == nil || bytes.Equal(secondary, []byte("null")) {
		return rows, nil
	}
	list := json.NewDecoder(bytes.NewReader(secondary))
	if start, err := list.Token(); err != nil || start != json.Delim('[') {
		return nil, errors.New("multiStackedCertificates must be an array")
	}
	for list.More() {
		if start, err := list.Token(); err != nil || start != json.Delim('{') {
			return nil, errors.New("expected a multi-stacked certificate object")
		}
		item, err := readExportFields(list, "certificate")
		if err != nil {
			return nil, err
		}
		if err := appendLeaf(item["certificate"]); err != nil {
			return nil, err
		}
	}
	return rows, nil
}

// Each vendor supplies its chain separately. Only one public leaf can identify
// the observed object. Keep invalid input as a row the operator can correct.
func setPublicDeploymentLeaf(row *Row, leaf string) {
	if len(leaf) > certinfo.MaxPublicCertificatePEMBytes {
		row.Fields["_error"] = "The public certificate exceeds the size limit."
		return
	}
	if leaf != "" {
		if _, err := certinfo.CanonicalCertificatePEM([]byte(leaf)); err != nil {
			row.Fields["_error"] = "This field must contain exactly one public X.509 certificate."
			return
		}
	}
	row.Fields["certificate_pem"] = leaf
}
