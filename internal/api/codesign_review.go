// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"net/http"

	"trstctl.com/trstctl/internal/approvalresource"
	"trstctl.com/trstctl/internal/crypto"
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
	// The simple signing payload that cosign writes names the image.
	var signed struct {
		Critical struct {
			Identity struct {
				Reference string `json:"docker-reference"`
			} `json:"identity"`
			Image struct {
				Digest string `json:"docker-manifest-digest"`
			} `json:"image"`
		} `json:"critical"`
	}
	if json.Unmarshal(req.Payload, &signed) != nil || signed.Critical.Image.Digest == "" {
		asked.Add("image", "not stated: the signed payload names no image")
		return asked, nil
	}
	asked.Add("image repository, read from the signed payload", orMissing(signed.Critical.Identity.Reference))
	asked.Add("image digest, read from the signed payload", signed.Critical.Image.Digest)
	return asked, nil
}
