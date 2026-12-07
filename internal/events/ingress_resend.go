// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"context"
	"fmt"
	"time"

	"github.com/nats-io/nats.go/jetstream"
)

// stagedPublish is the one fenced publication an admission attempt put on the
// wire: exactly the subject, bytes, message ID and fence the original used.
// It is recorded before the send, so a publish cut before it left the process
// can be re-sent too. It is owned by the ingress scope and dies with it.
type stagedPublish struct {
	subject string
	payload []byte
	eventID string
	stream  string
	tenant  string
	fence   uint64
}

// StagedPublishResend is the broker's answer to IngressResendStagedPublish.
type StagedPublishResend int

const (
	// StagedPublishInLog: the broker acknowledged the re-send, or acknowledged
	// it as a duplicate of the original. The event is in the log.
	StagedPublishInLog StagedPublishResend = iota + 1
	// StagedPublishFenceRefused: the broker refused the re-send because the
	// stream head is no longer at the fence. The caller must look the event ID
	// up: present means the original (or a duplicate) stored it, absent means
	// it was never stored and, the fence being passed, never can be.
	StagedPublishFenceRefused
)

// stagedPublishResendTimeout bounds the detached re-send.
const stagedPublishResendTimeout = 5 * time.Second

func (s *ingressProducerScope) recordStagedPublish(p stagedPublish) {
	s.mu.Lock()
	s.staged = &p
	s.mu.Unlock()
}

// IngressResendStagedPublish re-sends, once, the publication this admission
// attempt staged, on a context detached from ctx's cancellation and bounded by
// stagedPublishResendTimeout. It takes no event or bytes: it can only repeat
// the recorded publish (same subject, same wire bytes whose hash
// WithIngressWireStage staged, same message ID, same expected stream and same
// expected-last-sequence), so it cannot publish a different event. It is valid
// only inside the active admission scope, does not use the one-use publish
// callback, and refuses a position or event ID that is not the recorded one.
//
// Why a second delivery can never store the event twice. The re-send carries
// the original's expected-last-sequence F. The broker applies it atomically
// with the store: it succeeds only while the head is exactly F. Whichever copy
// (original or re-send) is stored first moves the head past F and the other is
// refused, whether or not JetStream's message-ID window (24h, eventDedupWindow)
// still remembers the ID. So even if the re-send fell outside the dedup
// window, a double store is impossible. If the head is past F the re-send is
// refused (or answered as a duplicate), and no delivery of the original can be
// stored later either: the head never moves back. A refusal therefore means
// "stored already, or never storable"; the caller's ID lookup tells which
// (JetStream ingests asynchronously, so a lookup alone before this call would
// not be a proof). Any other error or timeout is returned as is and proves
// nothing.
func IngressResendStagedPublish(ctx context.Context, eventID string, position AppendStreamPosition) (StagedPublishResend, error) {
	scope, ok := ctx.Value(ingressProducerContextKey{}).(*ingressProducerScope)
	if !ok || scope == nil || eventID == "" {
		return 0, ErrAppendAdmissionUnavailable
	}
	scope.mu.Lock()
	staged := scope.staged
	if !scope.active || scope.history == nil || staged == nil || position.log != scope.history ||
		staged.eventID != eventID || staged.stream != position.stream ||
		staged.tenant != position.tenantID || staged.fence != position.sequence {
		scope.mu.Unlock()
		return 0, ErrAppendAdmissionUnavailable
	}
	scope.historyCalls.Add(1)
	l := scope.history
	scope.mu.Unlock()
	defer scope.historyCalls.Done()

	resend, cancel := context.WithTimeout(context.WithoutCancel(ctx), stagedPublishResendTimeout)
	defer cancel()
	stream, err := l.js.Stream(resend, staged.stream)
	if err != nil {
		return 0, fmt.Errorf("events: resend staged publish: open stream: %w", err)
	}
	if err := l.requireNoPendingBackupRestoreStream(resend, stream); err != nil {
		return 0, err
	}
	_, err = l.js.Publish(resend, staged.subject, staged.payload,
		jetstream.WithMsgID(staged.eventID),
		jetstream.WithExpectStream(staged.stream),
		jetstream.WithExpectLastSequence(staged.fence))
	switch {
	case err == nil:
		return StagedPublishInLog, nil
	case appendPositionConflict(err):
		return StagedPublishFenceRefused, nil
	}
	return 0, fmt.Errorf("events: resend staged publish: %w", err)
}
