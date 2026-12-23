// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"testing"
	"time"
)

type clientFact struct{}

// A change goes on after its client has gone, with what the request carried, and ends when it
// is done or when the server stops.
func TestAChangeOutlivesItsClient(t *testing.T) {
	a := New(nil, nil, nil)
	start := func() (context.Context, context.CancelFunc, context.CancelFunc) {
		client, leave := context.WithCancel(context.WithValue(t.Context(), clientFact{}, "carried"))
		req, err := http.NewRequestWithContext(client, http.MethodPost, "/api/v1/owners", nil)
		if err != nil {
			t.Fatal(err)
		}
		change, done := a.changeContext(req)
		return change, done, leave
	}
	change, done, leave := start()
	leave()
	select {
	case <-change.Done():
		t.Fatal("the change ended with its client")
	case <-time.After(200 * time.Millisecond):
	}
	if change.Value(clientFact{}) != "carried" {
		t.Fatal("the change lost what its request carried")
	}
	done()
	if change.Err() == nil {
		t.Fatal("a change that is done keeps its context")
	}

	change, done, leave = start()
	defer done()
	// A change that is a part of this one ends with it and has no grace of its own.
	part, partDone := a.changeContext((&http.Request{}).WithContext(change))
	defer partDone()
	leave()
	a.Stop()
	defer func() {
		if part.Err() == nil {
			t.Error("a part of a change outlived the change")
		}
	}()
	select {
	case <-change.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("a server that stops waits for a change whose client has gone")
	}
}

// A command that waits for a reviewer is given up with the browser that sent it.
func TestARequestThatNeedsItsClientEndsWithIt(t *testing.T) {
	client, leave := context.WithCancel(t.Context())
	req, err := http.NewRequestWithContext(client, http.MethodPost, "/api/v1/access/sessions/x/terminals", nil)
	if err != nil {
		t.Fatal(err)
	}
	change, done := New(nil, nil, nil).changeContext(endsWithItsClient(req))
	defer done()
	leave()
	select {
	case <-change.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the command went on without the person who sent it")
	}
}
