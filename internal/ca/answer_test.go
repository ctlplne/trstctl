// SPDX-License-Identifier: BUSL-1.1

package ca_test

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/ca"
)

func TestCleanAnswerKeepsTheReasonAndDropsWhatWasSent(t *testing.T) {
	token := []byte("hunter2-secret")
	got := ca.CleanAnswer("provisioner not found or invalid audience (https://ca.corp.example.test:9000/1.0/sign)\n"+
		"token hunter2-secret eyJhbGciOiJFUzI1NiIsImtpZCI6IjEyMzQ1Njc4OTAifQ.e30.c2ln", token)
	if !strings.Contains(got, "invalid audience (https://ca.corp.example.test:9000/1.0/sign)") {
		t.Fatalf("the reason was lost: %q", got)
	}
	if strings.Contains(got, "hunter2") || strings.Contains(got, "eyJ") || strings.Contains(got, "\n") {
		t.Fatalf("a sent value survived: %q", got)
	}
}
