// SPDX-License-Identifier: BUSL-1.1

package ca

import (
	"errors"
	"net/http"
	"testing"
)

// Only answers that waiting cannot change are refusals.
func TestOnlyAnswersThatWaitingCannotChangeAreRefusals(t *testing.T) {
	for status, final := range map[int]bool{
		http.StatusBadRequest: true, http.StatusUnauthorized: true, http.StatusForbidden: true, http.StatusNotFound: true,
		http.StatusUnprocessableEntity: true, http.StatusConflict: false, http.StatusTooManyRequests: false,
		http.StatusInternalServerError: false, http.StatusServiceUnavailable: false,
	} {
		err := classifyRefusal(Refusal(status, "no"))
		if IsFinalRefusal(err) != final || IsRefusedIssue(err) != final {
			t.Errorf("HTTP %d: final=%v observed=%v, want %v", status, IsFinalRefusal(err), IsRefusedIssue(err), final)
		}
	}
	if !IsFinalRefusal(errors.Join(ErrRequestRefused)) || IsFinalRefusal(errors.New("connection refused")) {
		t.Error("a definitive refusal is one, a failed connection is not")
	}
}
