// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"trstctl.com/trstctl/internal/approvalresource"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/inputtext"
)

const codeSigningPayloadMax = 64 << 10

// codeSigningReviewFacts is what the person who approves a signature reads. A
// signature covers a digest, so what the digest stands for is either read from
// the payload that hashes to it, or is only the requester's word, or is not
// known. The facts say which.
func codeSigningReviewFacts(req CodeSigningRequest) ([]string, error) {
	var asked approvalresource.Asked
	orMissing := func(value string) string {
		if value == "" {
			return "not stated"
		}
		return value
	}
	asked.Add("name, in the requester's words", orMissing(req.ArtifactName))
	asked.Add("reason, in the requester's words", orMissing(req.Reason))
	if len(req.Payload) == 0 {
		if req.ArtifactType == "oci-image" {
			asked.Add("image", "not stated: the request holds only the digest of what is signed, so which image it is cannot be checked")
		}
		return asked, nil
	}
	if len(req.Payload) > codeSigningPayloadMax || string(crypto.SHA256Sum(req.Payload)) != string(req.Digest) {
		return nil, errStatus(http.StatusBadRequest, "payload must be the signed bytes themselves, at most 64 KiB, and digest its SHA-256")
	}
	// The simple signing payload that cosign writes names the image. A verifier may read another
	// copy of a field that stands twice, so such a payload is not put before anybody.
	if errors.Is(inputtext.OneSpelling(req.Payload), inputtext.ErrSecondSpelling) {
		return nil, errStatus(http.StatusBadRequest, "the payload names a field twice, so two verifiers can read two different images from it; write it with each field once")
	}
	digest := payloadText(req.Payload, "critical", "image", "docker-manifest-digest")
	if digest == "" {
		asked.Add("image", "not stated: the signed payload names no image")
		return asked, nil
	}
	asked.Add("image repository, read from the signed payload", orMissing(payloadText(req.Payload, "critical", "identity", "docker-reference")))
	asked.Add("image digest, read from the signed payload", digest)
	return asked, nil
}

// payloadText reads one text of a signed payload by its exact names, as a verifier does.
func payloadText(raw []byte, path ...string) string {
	for _, name := range path {
		var object map[string]json.RawMessage
		if json.Unmarshal(raw, &object) != nil {
			return ""
		}
		raw = object[name]
	}
	var text string
	if json.Unmarshal(raw, &text) != nil {
		return ""
	}
	return text
}
