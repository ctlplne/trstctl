// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/aimodel"
	"trstctl.com/trstctl/internal/rca"
)

type n0225Model struct{ reply string }

func (m n0225Model) Name() string { return "scripted" }
func (m n0225Model) Complete(context.Context, string) (string, error) {
	return m.reply, nil
}

// N0225: the response says, as its own field, whether the answer text opens
// with a model-written summary, so a client need not parse the text.
func TestN0225AnswerCarriesModelGenerated(t *testing.T) {
	ev := rca.Evidence{Question: "what happened?", Items: []rca.EvidenceItem{{Citation: "audit#1", Summary: "renewal failed"}}}
	request := httptest.NewRequest("GET", "/", nil)

	withModel := &API{ai: &aiSurface{be: AISurfaceBackend{Model: aimodel.New(n0225Model{reply: "The renewal failed [audit#1]."}, nil)}}}
	answer := withModel.synthesize(request, ev)
	body, err := json.Marshal(answer)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatal(err)
	}
	if generated, ok := decoded["model_generated"].(bool); !ok || !generated || !answer.Sufficient {
		t.Fatalf("a model-written answer is not marked: %s", body)
	}

	// A summary citing a record nobody gathered is dropped, and so is the mark.
	forged := &API{ai: &aiSurface{be: AISurfaceBackend{Model: aimodel.New(n0225Model{reply: "The key was exported [audit#999]."}, nil)}}}
	if answer := forged.synthesize(request, ev); answer.ModelGenerated {
		t.Fatalf("a dropped model summary is still marked model-generated: %+v", answer)
	}
	airGapped := &API{ai: &aiSurface{}}
	if answer := airGapped.synthesize(request, ev); answer.ModelGenerated || !answer.Sufficient {
		t.Fatalf("an evidence-only answer = %+v", answer)
	}
}
