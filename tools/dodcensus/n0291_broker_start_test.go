// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// N0291: a duplicate start is refused while the first is still launching, a
// failed launch frees the slot, and a wrong token never reserves one.
func TestN0291StartReservesSlotBeforeLaunch(t *testing.T) {
	broker := newInMemorySubstrateBroker(t.TempDir(), t.TempDir())
	broker.expect["row"] = runtimeExpectation{}
	start := func(token string) int {
		request := httptest.NewRequest(http.MethodPost, "/start", strings.NewReader(`{"token":"`+token+`","id":"row"}`))
		response := httptest.NewRecorder()
		broker.handleStart(response, request)
		return response.Code
	}
	if code := start("wrong"); code != http.StatusConflict || len(broker.sessions) != 0 {
		t.Fatalf("wrong token: status %d, sessions %d", code, len(broker.sessions))
	}
	// An empty expectation cannot launch: 502, and the slot is released.
	for i := 0; i < 2; i++ {
		if code := start(broker.token); code != http.StatusBadGateway || len(broker.sessions) != 0 {
			t.Fatalf("failed launch %d: status %d, sessions %d", i, code, len(broker.sessions))
		}
	}
	broker.sessions["row"] = &brokerSubstrate{stopped: true}
	if code := start(broker.token); code != http.StatusConflict {
		t.Fatalf("reserved slot: status %d, want 409", code)
	}
}
