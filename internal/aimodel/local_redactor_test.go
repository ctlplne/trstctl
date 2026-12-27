// SPDX-License-Identifier: BUSL-1.1

package aimodel

import (
	"context"
	"strings"
	"testing"
)

type serialModel struct{ sent string }

func (*serialModel) Name() string { return "capture" }
func (m *serialModel) Complete(_ context.Context, prompt string) (string, error) {
	m.sent = prompt
	return "", nil
}

// An answer that stays in the installation keeps the serial number; a model
// never receives it.
func TestSerialNumbersStayHomeAndSecretsDoNot(t *testing.T) {
	const serial = "59C7DB131F67491B"
	line := `certificate serial=` + serial + ` subject="shop" password=hunter2-not-real`
	local := LocalRedactor(line)
	if !strings.Contains(local, serial) || strings.Contains(local, "hunter2") {
		t.Fatalf("local answer = %q", local)
	}
	model := &serialModel{}
	if _, err := New(model, nil).Reason(context.Background(), local+" and serial number "+serial); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(model.sent, serial) || !strings.Contains(model.sent, "[REDACTED-SERIAL]") {
		t.Fatalf("the model received %q", model.sent)
	}
}
