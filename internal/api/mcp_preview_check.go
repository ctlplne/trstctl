// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/aimodel"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// The preview of an operation is the server's own reading of what it would do, and whether it
// can. An assistant's request is held to it before anybody is asked, and its words go to the
// person who decides.

const mcpEffectSentences = 20

// mcpPreviewRoute finds the preview of a changing operation: the route one step below it, with
// the same kind of request. A lifecycle change has a reading of its own.
func (a *API) mcpPreviewRoute(write route) (route, bool) {
	if write.opID == "transitionIdentity" {
		return route{}, false
	}
	wanted := write.path + "/preview"
	if write.opID == "createEndpointBindingBatch" {
		wanted = strings.TrimSuffix(write.path, "/batch") + "/batch-preview"
	}
	for _, rt := range a.routes() {
		if rt.method == http.MethodPost && rt.path == wanted && !rt.mutation && rt.handler != nil {
			return rt, true
		}
	}
	return route{}, false
}

// previewMCPChange runs the preview of the change that is asked for. A preview that refuses, or
// says that the change is not ready, refuses the request; otherwise its sentences are returned.
// A caller who may not read the preview gets neither: the route decides when the change runs.
func (a *API) previewMCPChange(r *http.Request, write route, body []byte) ([]string, error) {
	pr, ok := a.mcpPreviewRoute(write)
	principal, signedIn := r.Context().Value(principalCtxKey).(authz.Principal)
	if !ok || !signedIn || !principal.Can(pr.perm, authz.Scope{TenantID: principal.TenantID}) {
		return nil, nil
	}
	asked := a.previewRequestBody(pr, body)
	defer secret.Wipe(asked)
	view := r.Clone(r.Context())
	view.Method, view.URL.Path, view.URL.RawPath = pr.method, r.URL.Path+strings.TrimPrefix(pr.path, write.path), ""
	view.Body, view.ContentLength = io.NopCloser(bytes.NewReader(asked)), int64(len(asked))
	for _, name := range mcpPathParamNames(pr.path) {
		view.SetPathValue(name, r.PathValue(name))
	}
	rec := newMCPRESTRecorder()
	defer func() { secret.Wipe(rec.body.Bytes()) }()
	pr.handler(rec, view)
	var answer map[string]any
	_ = json.Unmarshal(rec.body.Bytes(), &answer)
	switch status := rec.status(); status {
	case http.StatusBadRequest, http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity:
		detail, _ := answer["detail"].(string)
		return nil, errStatus(status, "the preview of this change refuses it: "+previewSentence(detail))
	case http.StatusOK:
	default:
		return nil, nil
	}
	if ready, said := answer["ready"].(bool); said && !ready {
		reasons := previewSentences(answer, "blockers", "refusals", "warnings", "reasons")
		return nil, errStatus(http.StatusConflict, "this change would be refused: "+strings.Join(reasons, " "))
	}
	return previewEffects(answer), nil
}

// previewRequestBody keeps the fields of the change that the preview's request knows.
func (a *API) previewRequestBody(pr route, body []byte) []byte {
	schema := a.spec.Components.Schemas[pr.reqSchema]
	var fields map[string]json.RawMessage
	if schema == nil || len(schema.Properties) == 0 || json.Unmarshal(body, &fields) != nil {
		return bytes.Clone(body)
	}
	maps.DeleteFunc(fields, func(name string, _ json.RawMessage) bool { return schema.Properties[name] == nil })
	kept, err := json.Marshal(fields)
	if err != nil {
		return bytes.Clone(body)
	}
	return kept
}

func previewSentence(text string) string {
	return mcpCleanText(aimodel.ShortenBareHex(aimodel.ShownRedactor(text)), mcpAskedDigestedSize*2)
}

// previewSentences reads the named lists of a preview, in order.
func previewSentences(answer map[string]any, names ...string) []string {
	var out []string
	for _, name := range names {
		list, _ := answer[name].([]any)
		for _, item := range list {
			if text, ok := item.(string); ok {
				if text = previewSentence(text); text != "" && !slices.Contains(out, text) {
					out = append(out, text)
				}
			}
		}
	}
	return out
}

// previewEffects is what the preview says the change would do: what it writes, what it causes
// outside, what it warns of, and how many things it reaches.
func previewEffects(answer map[string]any) []string {
	out := previewSentences(answer, "consequences", "effects", "execution_external_effects", "external_effects", "execution_writes", "writes", "warnings")
	if irreversible, _ := answer["irreversible"].(bool); irreversible {
		out = append(out, "This cannot be undone.")
	}
	for _, name := range slices.Sorted(maps.Keys(answer)) {
		if count, ok := answer[name].(float64); ok && (strings.HasSuffix(name, "_count") || strings.HasPrefix(name, "affected_")) {
			out = append(out, strings.ReplaceAll(name, "_", " ")+": "+strconv.FormatFloat(count, 'f', -1, 64)+".")
		}
	}
	return out[:min(len(out), mcpEffectSentences)]
}

// effectFacts keeps the sentences with the request as it is opened. They stand beside the
// evidence, not in it: a count that has moved since does not make the same call another one.
func effectFacts(sentences []string) []string {
	facts := make([]string, 0, len(sentences))
	for i, sentence := range sentences {
		facts = append(facts, askedPrefix+"what it does "+strconv.Itoa(i+1)+": "+sentence)
	}
	return facts
}
