// SPDX-License-Identifier: BUSL-1.1
package events

import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

type appendGrantContextKey struct{}
type ingressProducerContextKey struct{}

// IngressAppend identifies one call to Append across its internal attempts.
// Two calls with the same event ID still have different identities.
type IngressAppend struct {
	eventID string
}

// RetryableIngressAppend lets a borrowed producer transaction associate a
// rolled-back staging attempt with its retry. An append at a stream position never
// retries internally and has no such identity.
func RetryableIngressAppend(ctx context.Context) *IngressAppend {
	scope, _ := ctx.Value(ingressProducerContextKey{}).(*ingressProducerScope)
	if scope == nil {
		return nil
	}
	scope.mu.Lock()
	defer scope.mu.Unlock()
	if !scope.active || scope.appendCall == nil || scope.appendCall.eventID == "" {
		return nil
	}
	return scope.appendCall
}

type ingressProducerScope struct {
	mu           sync.Mutex
	appendCall   *IngressAppend
	digest       []byte
	explicitTime bool
	active       bool
	history      *Log
	historyCalls sync.WaitGroup
	// fresh is set only by append, for the first admission attempt of an ID
	// the log minted or whose single-use mint token this call claimed.
	fresh *freshEventID
	// staged is the fenced publication this attempt put on the wire; see
	// IngressResendStagedPublish.
	staged *stagedPublish
}

type ingressHistoryReadContextKey struct{}

type ingressHistoryReadGrant struct {
	log    *Log
	active atomic.Bool
	// routeName is the durable name of the stream that owned events.> when this
	// grant's read wall opened. See activeStreamName for why it may be reused
	// until the wall closes, and never past it: the grant ends with the wall.
	routeMu   sync.Mutex
	routeName string
	// routeClear is that same stream once the wall has also seen that no backup
	// restore is bound to it.
	routeClear string
	// absent holds the event IDs that a lookup inside this wall proved absent, with
	// the state of the log it proved that for. outer is the wall this one opened in.
	absent map[string]schedulerSafetyState
	outer  *ingressHistoryReadGrant
}

// noteAbsent remembers that the log held no event with this ID when it was at state.
func (g *ingressHistoryReadGrant) noteAbsent(eventID string, state schedulerSafetyState) {
	if g == nil {
		return
	}
	g.routeMu.Lock()
	defer g.routeMu.Unlock()
	if g.absent == nil {
		g.absent = make(map[string]schedulerSafetyState)
	}
	if len(g.absent) < 64 {
		g.absent[eventID] = state
	}
}

func (g *ingressHistoryReadGrant) absentAt(eventID string) (state schedulerSafetyState, known bool) {
	for ; g != nil && !known; g = g.outer {
		if g.active.Load() {
			g.routeMu.Lock()
			state, known = g.absent[eventID]
			g.routeMu.Unlock()
		}
	}
	return state, known
}

// stillAbsent reports that this read wall has already looked for the ID and that the
// log is exactly as it was then. A command asks for the identity of its event before it
// prepares it, and its append asks twice more; when nothing was appended in between,
// the broker's word for that is the whole answer.
func (l *Log) stillAbsent(ctx context.Context, eventID string) bool {
	state, known := l.routeGrant(ctx).absentAt(eventID)
	if !known {
		return false
	}
	now, err := l.schedulerSafetySnapshot(ctx)
	return err == nil && now.LastSequence == state.LastSequence && appendOnlySince(state, now)
}

// clearRoute returns the wall's stream if the wall has already proven it owns
// events.> and has no pending restore.
func (g *ingressHistoryReadGrant) clearRoute() string {
	g.routeMu.Lock()
	defer g.routeMu.Unlock()
	if g.routeName == "" || g.routeName != g.routeClear {
		return ""
	}
	return g.routeName
}

func (g *ingressHistoryReadGrant) setRouteClear(name string) {
	g.routeMu.Lock()
	g.routeName, g.routeClear = name, name
	g.routeMu.Unlock()
}

func (g *ingressHistoryReadGrant) cachedRouteName() string {
	g.routeMu.Lock()
	defer g.routeMu.Unlock()
	return g.routeName
}

func (g *ingressHistoryReadGrant) setRouteName(name string) {
	g.routeMu.Lock()
	g.routeName = name
	g.routeMu.Unlock()
}

// routeGrant returns the live ingress read-wall grant ctx runs inside, if any.
func (l *Log) routeGrant(ctx context.Context) *ingressHistoryReadGrant {
	grant, _ := ctx.Value(ingressHistoryReadContextKey{}).(*ingressHistoryReadGrant)
	if grant == nil || grant.log != l || !grant.active.Load() {
		return nil
	}
	return grant
}

// IngressHistoryReadPreheld reports whether the caller entered this exact
// log's history read wall before beginning append admission. Transaction
// owners use it to prove that their already-open B did not precede history A.
func IngressHistoryReadPreheld(ctx context.Context) bool {
	scope, _ := ctx.Value(ingressProducerContextKey{}).(*ingressProducerScope)
	grant, _ := ctx.Value(ingressHistoryReadContextKey{}).(*ingressHistoryReadGrant)
	if scope == nil || grant == nil {
		return false
	}
	scope.mu.Lock()
	active := scope.active && grant.log == scope.history
	scope.mu.Unlock()
	return active && grant.active.Load()
}

// WithIngressHistoryRead lets the active append adapter acquire the source
// generation's read wall before it opens its durable commit transaction. The
// callback receives the reentrant read context used by protected publication.
// A retained admission context has no authority after Append or Import returns.
func WithIngressHistoryRead(ctx context.Context, fn func(context.Context) error) error {
	scope, ok := ctx.Value(ingressProducerContextKey{}).(*ingressProducerScope)
	if !ok || scope == nil || fn == nil {
		return ErrAppendAdmissionUnavailable
	}
	scope.mu.Lock()
	if !scope.active || scope.history == nil {
		scope.mu.Unlock()
		return ErrAppendAdmissionUnavailable
	}
	scope.historyCalls.Add(1)
	log := scope.history
	scope.mu.Unlock()
	defer scope.historyCalls.Done()
	return log.WithHistoryRead(ctx, fn)
}

// IngressProducerMAC computes the target-local journal commitment only for
// the exact normalized producer view inside its active admission callback.
// The returned MAC can be persisted; the readable view cannot.
func IngressProducerMAC(ctx context.Context, key []byte, keyID string, event Event) ([]byte, bool, error) {
	scope, ok := ctx.Value(ingressProducerContextKey{}).(*ingressProducerScope)
	if !ok || scope == nil {
		return nil, false, ErrAppendAdmissionUnavailable
	}
	scope.mu.Lock()
	defer scope.mu.Unlock()
	if !scope.active {
		return nil, false, ErrAppendAdmissionUnavailable
	}
	digest, err := appendProducerDigest(event, scope.explicitTime)
	if err != nil {
		return nil, false, err
	}
	defer secret.Wipe(digest)
	if !crypto.ConstantTimeEqual(scope.digest, digest) {
		return nil, false, ErrAppendAdmissionUnavailable
	}
	mac, err := appendProducerMAC(key, keyID, event, scope.explicitTime)
	if err != nil {
		return nil, false, err
	}
	return mac, scope.explicitTime, nil
}

// IngressCanonicalProducerMAC authenticates a returned canonical event under
// the same active attempt's key and explicit-time choice. A public duplicate
// may intentionally have a different MAC from the discarded candidate.
func IngressCanonicalProducerMAC(ctx context.Context, key []byte, keyID string,
	canonical Event,
) ([]byte, bool, error) {
	scope, ok := ctx.Value(ingressProducerContextKey{}).(*ingressProducerScope)
	if !ok || scope == nil {
		return nil, false, ErrAppendAdmissionUnavailable
	}
	scope.mu.Lock()
	defer scope.mu.Unlock()
	if !scope.active {
		return nil, false, ErrAppendAdmissionUnavailable
	}
	mac, err := appendProducerMAC(key, keyID, canonical, scope.explicitTime)
	if err != nil {
		return nil, false, err
	}
	return mac, scope.explicitTime, nil
}

// The grant is scoped to one normalized producer call. Protection may replace
// the stored Data/Actor fields, while the in-memory Event still carries their
// producer view through the publication boundary.
type appendGrant struct {
	log          *Log
	digest       []byte
	explicitTime bool
	active       atomic.Bool
}

func appendProducerView(event Event, explicitTime bool) ([]byte, error) {
	return json.Marshal(struct {
		ID, Type, TenantID string
		Time               int64
		SchemaVersion      int
		Data               []byte
		Actor              *Actor
		ExplicitTime       bool
	}{event.ID, event.Type, event.TenantID, event.Time.UnixNano(),
		event.SchemaVersion, event.Data, event.Actor, explicitTime})

}

func appendProducerDigest(event Event, explicitTime bool) ([]byte, error) {
	wire, err := appendProducerView(event, explicitTime)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(wire)
	return crypto.SHA256Sum(wire), nil
}

// appendProducerMAC binds the readable normalized producer view to a distinct
// versioned target-local integrity key. Only this keyed value may be retained
// in the ingress journal; the readable view and its unkeyed digest stay local.
func appendProducerMAC(key []byte, keyID string, event Event, explicitTime bool) ([]byte, error) {
	if len(key) != 32 || keyID == "" {
		return nil, ErrAppendAdmissionUnavailable
	}
	// The append path fills an omitted Time on every attempt. Bind the caller's
	// time only when it was supplied, so an otherwise identical retry has the
	// same journal identity after normalization.
	if !explicitTime {
		event.Time = time.Unix(0, 0)
	}
	wire, err := appendProducerView(event, explicitTime)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(wire)
	const domain = "trstctl.event-ingress.producer.v1\x00"
	material := make([]byte, 0, len(domain)+len(keyID)+1+len(wire))
	material = append(material, domain...)
	material = append(material, keyID...)
	material = append(material, 0)
	material = append(material, wire...)
	defer secret.Wipe(material)
	return crypto.HMACSHA256(key, material), nil
}

func (l *Log) withAppendGrant(ctx context.Context, event Event, explicitTime bool,
	fn func(context.Context) (Event, error),
) (Event, error) {
	digest, err := appendProducerDigest(event, explicitTime)
	if err != nil {
		return Event{}, err
	}
	grant := &appendGrant{log: l, digest: digest, explicitTime: explicitTime}
	grant.active.Store(true)
	defer func() {
		grant.active.Store(false)
		secret.Wipe(grant.digest)
	}()
	return fn(context.WithValue(ctx, appendGrantContextKey{}, grant))
}

func (l *Log) requireAppendGrant(ctx context.Context, event Event) error {
	grant, ok := ctx.Value(appendGrantContextKey{}).(*appendGrant)
	if !ok || grant == nil || grant.log != l || !grant.active.Load() {
		return ErrAppendAdmissionUnavailable
	}
	digest, err := appendProducerDigest(event, grant.explicitTime)
	if err != nil {
		return err
	}
	defer secret.Wipe(digest)
	if !crypto.ConstantTimeEqual(grant.digest, digest) {
		return ErrAppendAdmissionUnavailable
	}
	return nil
}
