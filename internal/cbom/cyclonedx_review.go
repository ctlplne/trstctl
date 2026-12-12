// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
)

// ImportReview lists source fields an inventory export cannot reproduce
// verbatim. Each JSON pointer identifies a field or an entire subtree, never
// its contents. The uploader keeps the original. Only one page lives in RAM.
type ImportReview struct {
	SpecVersion string         `json:"spec_version"`
	SHA256      string         `json:"input_sha256"`
	Total       int            `json:"total"`
	Next        int            `json:"next_offset,omitempty"`
	Changes     []ImportChange `json:"changes"`
}
type ImportChange struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

const reviewPageSize = 100

type reviewReader struct {
	d         *json.Decoder
	projected []bool
	index     int
	offset    int
	review    ImportReview
}

func reviewProjection(data []byte, version string, projected []bool, offset int) (ImportReview, error) {
	r := reviewReader{d: json.NewDecoder(bytes.NewReader(data)), projected: projected, offset: offset,
		review: ImportReview{SpecVersion: version, SHA256: "sha256:" + crypto.SHA256Hex(data), Changes: []ImportChange{}}}
	r.d.UseNumber()
	if err := r.object("document", "", 0); err != nil {
		return ImportReview{}, err
	}
	if r.index != len(projected) {
		return ImportReview{}, errors.New("cbom: inconsistent component list")
	}
	if offset < 0 || offset > r.review.Total {
		return ImportReview{}, errors.New("cbom: invalid review offset")
	}
	if offset+len(r.review.Changes) < r.review.Total {
		r.review.Next = offset + len(r.review.Changes)
	}
	return r.review, nil
}

func (r *reviewReader) change(path, reason string) {
	if r.review.Total >= r.offset && len(r.review.Changes) < reviewPageSize {
		r.review.Changes = append(r.review.Changes, ImportChange{Path: path, Reason: reason})
	}
	r.review.Total++
}

// Consume in wire order. Nested components use the same pre-order as
// flattenComponents. Skip extension values whole, including any key material.
func (r *reviewReader) object(kind, path string, depth int) error {
	if depth > 128 {
		return errors.New("cbom: component nesting exceeds 128 levels")
	}
	token, err := r.d.Token()
	if err != nil || token != json.Delim('{') {
		return errors.New("cbom: expected an object in the inventory")
	}
	var ignored bool
	if kind == "component" {
		if r.index >= len(r.projected) {
			return errors.New("cbom: inconsistent component count")
		}
		ignored = !r.projected[r.index]
		r.index++
		if ignored {
			r.change(path, "no_finding")
		}
	}
	seen := map[string]bool{}
	for r.d.More() {
		tok, err := r.d.Token()
		key, ok := tok.(string)
		if err != nil || !ok || len(seen) >= 4096 || len(key) > 512 {
			return errors.New("cbom: invalid or oversized object field list")
		}
		folded := strings.ToLower(key)
		if seen[folded] {
			return errors.New("cbom: duplicate or ambiguous field")
		}
		seen[folded] = true
		pointer := path + "/" + strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
		action := projectionAction(kind, key)
		if ignored && action != "components" {
			action = "skip"
		}
		switch action {
		case "components", "dependencies":
			if err := r.array(action, pointer, depth+1); err != nil {
				return err
			}
		case "cryptoProperties", "certificateProperties", "relatedCryptoMaterialProperties", "protocolProperties", "algorithmProperties", "evidence":
			if err := r.object(action, pointer, depth+1); err != nil {
				return err
			}
		default:
			if action != "skip" {
				r.change(pointer, action)
			}
			var discard json.RawMessage
			if err := r.d.Decode(&discard); err != nil {
				return err
			}
		}
	}
	_, err = r.d.Token()
	return err
}

func (r *reviewReader) array(kind, path string, depth int) error {
	tok, err := r.d.Token()
	if err != nil || tok != json.Delim('[') {
		return errors.New("cbom: expected an array in the inventory")
	}
	item := "component"
	if kind == "dependencies" {
		item = "dependency"
	}
	for i := 0; r.d.More(); i++ {
		if err := r.object(item, path+"/"+strconv.Itoa(i), depth); err != nil {
			return err
		}
	}
	_, err = r.d.Token()
	return err
}

// Values used to derive a finding can be classified, normalized or combined
// with other inputs. Their exact representation stays with the source file.
func projectionAction(kind, field string) string {
	switch kind {
	case "document":
		switch field {
		case "components", "dependencies":
			return field
		case "bomFormat", "specVersion":
			return "skip"
		case "serialNumber", "version":
			return "document_identity"
		}
	case "component":
		switch field {
		case "components", "cryptoProperties", "evidence":
			return field
		case "name", "type", "version", "hashes":
			return "classified"
		case "bom-ref":
			return "relationship"
		}
	case "dependency":
		switch field {
		case "ref", "dependsOn", "provides":
			return "relationship"
		}
	case "cryptoProperties":
		switch field {
		case "algorithmProperties", "certificateProperties", "relatedCryptoMaterialProperties", "protocolProperties":
			return field
		case "assetType":
			return "classified"
		}
	case "certificateProperties":
		switch field {
		case "fingerprint":
			return "supplier_fingerprint"
		case "relatedCryptographicAssets", "subjectPublicKeyRef":
			return "relationship"
		case "certificateFormat", "subjectName", "issuerName", "serialNumber", "notValidBefore", "notValidAfter":
			return "classified"
		}
	case "relatedCryptoMaterialProperties":
		switch field {
		case "algorithmRef", "relatedCryptographicAssets":
			return "relationship"
		case "size", "type":
			return "classified"
		}
	case "algorithmProperties":
		if field == "parameterSetIdentifier" || field == "curve" {
			return "classified"
		}
	case "protocolProperties":
		if field == "type" || field == "version" || field == "cipherSuites" {
			return "classified"
		}
	case "evidence":
		if field == "occurrences" {
			return "location"
		}
	}
	return "not_stored"
}
