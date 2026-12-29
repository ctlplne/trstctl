// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/store"
)

// FailureFacts say which channel failed, where the installation tried to reach
// it and what the receiver answered. They hold a host and port the operator
// configured and a short code, never an address with its path, a token or the
// body of an answer (AN-8).
type FailureFacts struct {
	Channel string
	Target  string
	Detail  string
	Class   string
}

// StatusError is implemented by a channel's error for a receiver that answered
// with an error status. Only the number is read.
type StatusError interface{ HTTPStatus() int }

// TargetError is implemented by an error that knows the host and port it was
// trying to reach.
type TargetError interface{ DeliveryTarget() string }

// DetailError is implemented by an error that carries one short code from the
// receiver, such as "SMTP 550".
type DetailError interface{ DeliveryDetail() string }

type classedChannelError interface{ SafeDeliveryClass() string }

// classifyChannelFailure reads, from the error of one channel and the trace of
// its requests, the step that failed. It reads no text from the error.
func classifyChannelFailure(channel string, err error, trace *netsec.SendTrace) FailureFacts {
	facts := FailureFacts{Channel: normalizeChannelName(channel)}
	var target TargetError
	if errors.As(err, &target) {
		facts.Target = target.DeliveryTarget()
	}
	var detail DetailError
	if errors.As(err, &detail) {
		facts.Detail = detail.DeliveryDetail()
	}
	var classed classedChannelError
	if errors.As(err, &classed) {
		facts.Class = classed.SafeDeliveryClass()
	}
	if facts.Target == "" {
		facts.Target = trace.Target()
	}
	if facts.Class != "" {
		return facts
	}
	switch trace.FailedStep() {
	case netsec.StepLookup:
		facts.Class = store.NotificationChannelNameNotFound
	case netsec.StepConnect:
		facts.Class = store.NotificationChannelUnreachable
	case netsec.StepTLS:
		facts.Class = store.NotificationChannelTLSRefused
	}
	if facts.Class != "" {
		return facts
	}
	var status StatusError
	if errors.As(err, &status) {
		facts.Class = store.NotificationChannelRefused
		if code := status.HTTPStatus(); code == 401 || code == 403 {
			facts.Class = store.NotificationChannelSignInRefused
		}
		facts.Detail = fmt.Sprintf("HTTP %d", status.HTTPStatus())
		return facts
	}
	var network net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &network) && network.Timeout()) {
		facts.Class = "external_delivery_timeout"
	}
	return facts
}

// channelFailure is the error of a fan-out in which at least one channel
// failed. Its text is the list of failures the dispatcher always returned; the
// first failure that has a class names the channel, host and reason for the
// log, the notification list and the channel's page.
type channelFailure struct {
	text  string
	facts FailureFacts
	all   []FailureFacts
}

func (e *channelFailure) Error() string              { return e.text }
func (e *channelFailure) DeliveryChannel() string    { return e.facts.Channel }
func (e *channelFailure) DeliveryTarget() string     { return e.facts.Target }
func (e *channelFailure) DeliveryDetail() string     { return e.facts.Detail }
func (e *channelFailure) failureFacts() FailureFacts { return e.facts }
func (e *channelFailure) allFacts() []FailureFacts   { return e.all }

// classedChannelFailure is a channelFailure whose step is known. A failure with no known step
// carries no class, so nothing downstream reads one from it.
type classedChannelFailure struct{ *channelFailure }

func (e classedChannelFailure) SafeDeliveryClass() string { return e.facts.Class }

func newChannelFailure(text string, facts FailureFacts, all []FailureFacts) error {
	failure := &channelFailure{text: text, facts: facts, all: all}
	if facts.Class == "" {
		return failure
	}
	return classedChannelFailure{failure}
}

// AllChannelFailureFacts returns the facts of every channel that failed in the fan-out, each of
// which belongs to that channel's own health.
func AllChannelFailureFacts(err error) []FailureFacts {
	var failure interface{ allFacts() []FailureFacts }
	if errors.As(err, &failure) {
		return failure.allFacts()
	}
	return nil
}

// ChannelFailureFacts returns the facts an error carries about the channel that
// failed, and whether it carries any.
func ChannelFailureFacts(err error) (FailureFacts, bool) {
	var failure interface{ failureFacts() FailureFacts }
	if errors.As(err, &failure) && failure.failureFacts().Channel != "" {
		return failure.failureFacts(), true
	}
	return FailureFacts{}, false
}

// failureSentence is the one line the log and the other channels carry for a
// channel that does not deliver.
func failureSentence(facts FailureFacts) string {
	parts := []string{facts.Channel}
	if facts.Target != "" {
		parts = append(parts, "at "+facts.Target)
	}
	if facts.Class != "" {
		parts = append(parts, "("+facts.Class)
		if facts.Detail != "" {
			parts[len(parts)-1] += ", " + facts.Detail
		}
		parts[len(parts)-1] += ")"
	}
	return strings.Join(parts, " ")
}

// channelFailingAttempt is the attempt at which a channel counts as failing: the third failure in a row.
const channelFailingAttempt = 3

// channelOutages remembers which channels were reported as failing, so that an outage with a hundred
// waiting notices is one report and not a hundred. It is kept in memory: a restarted control plane, or
// another replica, may report the same outage once more.
type channelOutages struct {
	mu       sync.Mutex
	reported map[string]time.Time
}

// channelOutageRepeat is how long after a report an outage that lasts is reported again.
const channelOutageRepeat = 24 * time.Hour

func (o *channelOutages) begin(tenant, channel string, now time.Time) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	key := tenant + "\x00" + channel
	if at, known := o.reported[key]; known && now.Sub(at) < channelOutageRepeat {
		return false
	}
	if o.reported == nil {
		o.reported = map[string]time.Time{}
	}
	o.reported[key] = now
	return true
}

func (o *channelOutages) ended(tenant, channel string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.reported, tenant+"\x00"+channel)
}

// reportFailingChannel tells the person through another channel when one has failed three times in
// a row: once for an outage, and once a day while it lasts. A mail server that refuses one person's
// address is not a failing channel. When no other channel exists, the log and Home are the only
// places that say so.
func (d *Dispatcher) reportFailingChannel(ctx context.Context, message DeliveryMessage, alert Alert, delivered []Notifier, facts FailureFacts) {
	if message.Attempts != channelFailingAttempt || facts.Channel == "" || alert.Kind == KindChannelFailing ||
		facts.Class == store.NotificationMailRecipientRefused || !d.outages.begin(message.TenantID, facts.Channel, time.Now()) {
		return
	}
	notice := Alert{
		Kind:     KindChannelFailing,
		TenantID: alert.TenantID,
		Severity: AlertSeverityWarning,
		Subject:  "A notification channel does not deliver",
		Detail: failureSentence(facts) + " has failed " + fmt.Sprint(channelFailingAttempt) +
			" times in a row. Notices wait and go out when it works again. Open Notifications in the console to see why and to fix it.",
	}
	seen := map[string]bool{facts.Channel: true}
	for _, other := range append(append([]Notifier(nil), delivered...), d.channels...) {
		name := normalizeChannelName(other.Name())
		if seen[name] {
			continue
		}
		seen[name] = true
		sendCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := other.Notify(sendCtx, notice)
		cancel()
		if err != nil {
			slog.Default().Warn("a notification channel is failing and its report through another channel did not go out",
				"failing_channel", facts.Channel, "reporting_channel", other.Name())
		}
	}
}

// StatusRefusal is the error of a receiver that answered with an error status. It carries the
// channel's name and the number, never the body.
type StatusRefusal struct {
	Channel string
	Status  int
}

func (e *StatusRefusal) Error() string {
	return fmt.Sprintf("tenant channel %q: endpoint returned HTTP %d", e.Channel, e.Status)
}

// HTTPStatus is the number the receiver answered with.
func (e *StatusRefusal) HTTPStatus() int { return e.Status }
