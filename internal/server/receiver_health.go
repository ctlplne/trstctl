// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"trstctl.com/trstctl/internal/ca"

	dnsrfc2136 "trstctl.com/trstctl/internal/dns/rfc2136"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// receiverHealth records what one delivery showed about the CA or DNS server it
// called: whether it answered, and whether it failed as a whole.
type receiverHealth struct {
	answered, unwell atomic.Bool
	// keepAnswer asks for the sentence of a refusal, which answer then holds.
	keepAnswer bool
	answer     atomic.Pointer[string]
	// lost is the last request that got no answer at all.
	lost atomic.Pointer[lostRequest]
}

type lostRequest struct {
	host string
	err  error
}

// unanswered is why the requests to the host of endpoint got no answer at all, or "" when
// one of them was answered or they went elsewhere, such as to a DNS provider.
func (h *receiverHealth) unanswered(endpoint string) string {
	lost := h.lost.Load()
	if lost == nil {
		return ""
	}
	if at, err := url.Parse(endpoint); err == nil && at.Host != "" && at.Host != lost.host {
		return ""
	}
	return store.CAUnreachablePrefix + unreachableReason(lost.err)
}

type receiverHealthKey struct{}

// watchReceiver returns a context under which watched HTTP clients report.
func watchReceiver(ctx context.Context) (context.Context, *receiverHealth) {
	health := &receiverHealth{}
	return context.WithValue(ctx, receiverHealthKey{}, health), health
}

// judge marks a failure as the command's own unless the delivery showed that the
// receiver does not work: no connection, a server error or a refused credential.
func (h *receiverHealth) judge(err error) error {
	if err == nil || h.unwell.Load() {
		return err
	}
	var network net.Error
	var rcode *dnsrfc2136.RcodeError
	switch {
	case errors.As(err, &rcode):
		if rcode.ServerFault() {
			return err
		}
		return orchestrator.CommandFailure(err, true)
	case errors.As(err, &network) && !h.answered.Load():
		return err
	}
	return orchestrator.CommandFailure(err, h.answered.Load())
}

// watchedTransport reports each exchange to the delivery that made it.
type watchedTransport struct{ next http.RoundTripper }

func (t watchedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(req)
	health, _ := req.Context().Value(receiverHealthKey{}).(*receiverHealth)
	if health == nil {
		return resp, err
	}
	if health.keepAnswer && err == nil && resp.StatusCode >= http.StatusBadRequest {
		sentence := refusalSentence(req, resp)
		health.answer.Store(&sentence)
	}
	switch {
	case err != nil:
		// A canceled delivery says nothing about the receiver.
		if !errors.Is(err, context.Canceled) {
			health.unwell.Store(true)
			health.lost.Store(&lostRequest{host: req.URL.Host, err: err})
		}
	case resp.StatusCode >= http.StatusInternalServerError || resp.StatusCode == http.StatusUnauthorized:
		health.unwell.Store(true)
	default:
		health.answered.Store(true)
	}
	return resp, err
}

// maxRefusalBody bounds how much of a refusal is read for its sentence.
const maxRefusalBody = 4 << 10

// refusalSentence reads what an API said about refusing a request and puts the
// body back for the caller. Everything that was sent is removed from it.
func refusalSentence(req *http.Request, resp *http.Response) string {
	head, err := io.ReadAll(io.LimitReader(resp.Body, maxRefusalBody))
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head), resp.Body), resp.Body}
	if err != nil {
		head = nil
	}
	var sent [][]byte
	for _, values := range req.Header {
		for _, value := range values {
			sent = append(sent, []byte(value), []byte(strings.TrimPrefix(value, "Bearer ")))
		}
	}
	// Refusal keeps the status and cleans the sentence.
	return ca.AnswerText(ca.Refusal(resp.StatusCode, apiSentence(head), sent...))
}

// apiSentence takes the message out of the error shapes that DNS APIs use.
func apiSentence(body []byte) string {
	var shaped any
	if json.Unmarshal(body, &shaped) == nil {
		if found := jsonSentence(shaped, 0); found != "" {
			return found
		}
	}
	text := string(body)
	if _, after, found := strings.Cut(text, "<Message>"); found {
		message, _, _ := strings.Cut(after, "</Message>")
		return message
	}
	if strings.HasPrefix(strings.TrimSpace(text), "<") {
		return ""
	}
	return text
}

func jsonSentence(value any, depth int) string {
	if depth > 3 {
		return ""
	}
	switch v := value.(type) {
	case string:
		return v
	case []any:
		for _, item := range v {
			if found := jsonSentence(item, depth+1); found != "" {
				return found
			}
		}
	case map[string]any:
		for _, key := range []string{"message", "errorMessage", "detail", "error_description", "error", "errors"} {
			if found := jsonSentence(v[key], depth+1); found != "" {
				return found
			}
		}
	}
	return ""
}

// dnsAnswerPrefix starts every sentence that dnsAnswer makes.
const dnsAnswerPrefix = "the DNS "

// dnsAnswer says what a DNS provider or server answered to a failed change, or "".
func (h *receiverHealth) dnsAnswer(err error) string {
	var rcode *dnsrfc2136.RcodeError
	if errors.As(err, &rcode) {
		return dnsAnswerPrefix + "server answered " + rcode.Name() + ca.CleanAnswer(strings.TrimPrefix(rcode.Error(), "rfc2136: update failed with DNS rcode "+strconv.Itoa(rcode.Code)+" ("+rcode.Name()+")"))
	}
	if sentence := h.answer.Load(); sentence != nil {
		return dnsAnswerPrefix + "provider refused: " + *sentence
	}
	return ""
}

// CloseIdleConnections keeps the client's own method working.
func (t watchedTransport) CloseIdleConnections() {
	if closer, ok := t.next.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// dnsAPIClient is the guarded client for a DNS provider's HTTP API.
func dnsAPIClient(opts netsec.SafeClientOptions) *http.Client {
	opts.AllowPrivateCIDRs = append([]netip.Prefix(nil), opts.AllowPrivateCIDRs...)
	client := netsec.SafeClientWithOptions(30*time.Second, opts)
	client.Transport = watchedTransport{client.Transport}
	return client
}

// publishRevocation delivers a revocation. One identity's revocation that fails
// says nothing about another's, so only an authority's own lane keeps a circuit.
func (d *issuanceDispatcher) publishRevocation(ctx context.Context, m orchestrator.Message) error {
	ctx, health := watchReceiver(ctx)
	err := health.judge(d.handleRevoke(ctx, m))
	if err != nil && m.EffectLane == m.Destination {
		return orchestrator.CommandFailure(err, false)
	}
	return err
}
