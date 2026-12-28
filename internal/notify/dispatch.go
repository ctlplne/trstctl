// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/branding"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/egress"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/store"
)

// S10.2 — the notification template. notify already defines the Alert vocabulary and
// the notification.* outbox destinations (the producer side); this adds the consumer
// side: a Notifier interface every channel implements, a Dispatcher that delivers a
// notification.* outbox entry to the registered channels (AN-6), and a conformance
// harness each channel self-validates against — the notification analog of the
// connector SDK (S5.5).

// RedactedPolicyRefusal returns only the safe reason for an HTTP policy
// rejection. Run this before dropping URL-bearing errors in each channel.
// A timeout, connection error or receiver response is a different outcome.
func RedactedPolicyRefusal(err error) error {
	switch {
	case errors.Is(err, netsec.ErrSSRFBlocked):
		return netsec.ErrSSRFBlocked
	case errors.Is(err, egress.ErrBlocked), errors.Is(err, netsec.ErrHTTPPolicyBlocked):
		return netsec.ErrHTTPPolicyBlocked
	default:
		return nil
	}
}

// Notifier delivers an Alert to one channel (Slack, Teams, PagerDuty, OpsGenie, a
// generic webhook, email, ...).
type Notifier interface {
	// Name identifies the channel.
	Name() string
	// Notify delivers the alert. Delivery is at-least-once (the outbox may retry), so
	// Notify must be safe to call more than once for the same alert and must never
	// panic on a sparse alert.
	Notify(ctx context.Context, alert Alert) error
}

// RecipientChannel is a channel that can address one named person: the
// operator's email channel with named recipients (A258-L2). An alert with a
// Recipient is delivered only by such channels.
type RecipientChannel interface {
	AddressesRecipients() bool
}

// CaseChannel is a channel that follows cases, such as a ticket system: it takes
// only the alerts that are about one.
type CaseChannel interface {
	Carries(Alert) bool
}

// carrying drops the channels that do not take this alert.
func carrying(channels []Notifier, alert Alert) []Notifier {
	out := make([]Notifier, 0, len(channels))
	for _, ch := range channels {
		if cc, ok := ch.(CaseChannel); ok && !cc.Carries(alert) {
			if ephemeral, ok := ch.(interface{ Release() }); ok {
				ephemeral.Release()
			}
			continue
		}
		out = append(out, ch)
	}
	return out
}

// AddressesRecipients reports whether any of channels delivers an alert to
// its named Recipient.
func AddressesRecipients(channels []Notifier) bool {
	for _, ch := range channels {
		if rc, ok := ch.(RecipientChannel); ok && rc.AddressesRecipients() {
			return true
		}
	}
	return false
}

// DeliveryNotifier optionally receives the dispatcher's exact command binding.
// It lets a transport retain a receiver identity across retries without trusting
// IDs from alert text or changing the stored alert/plugin contract. DeliveredAt
// is not set yet: this is an attempted delivery, not a successful receipt.
type DeliveryNotifier interface {
	Notifier
	NotifyDelivery(context.Context, Alert, NotificationDeliveryReceipt) error
}

// A test bound to a different destination can never be repaired by
// redelivery. Report it separately from temporary receiver outages.
type testDestinationChanged struct{}

func (testDestinationChanged) Error() string {
	return "notify: channel test destination changed or cannot be verified; review the channel and queue a new test"
}

func (testDestinationChanged) SafeDeliveryClass() string {
	return "notification_test_destination_changed"
}

// noReceiverError carries a fixed public class; receiver URLs, credentials and
// raw transport errors must never enter the outbox's operator-visible error.
type noReceiverError struct{ missing string }

func (e noReceiverError) Error() string {
	if e.missing != "" {
		return e.missing
	}
	return "notify: no configured notification receiver; configure a channel and retry delivery"
}
func (noReceiverError) SafeDeliveryClass() string { return "notification_receiver_not_configured" }

// NoAdditionalReceivers distinguishes a standalone approval from an
// incomplete route. A separate Slack app posting cannot satisfy an explicitly
// configured second channel.
func NoAdditionalReceivers(err error) bool {
	var problem noReceiverError
	return errors.As(err, &problem) && problem.missing == ""
}

// A receiver refused by outbound policy is actionable, but the address and
// original transport error must stay out of delivery records.
type destinationBlockedError struct {
	beforeSend bool
	// hint names the setting that would allow the destination, for the channels that have one.
	hint string
}

// AllDestinationsBlockedBeforeSend is true only when no receiver request
// could have been written on this dispatch. A successful sibling delivery,
// an uncertain write, or a receipt failure must never supply that proof.
func AllDestinationsBlockedBeforeSend(err error) bool {
	var blocked destinationBlockedError
	return errors.As(err, &blocked) && blocked.beforeSend
}

func (e destinationBlockedError) Error() string {
	return "notify: outbound policy blocked a notification destination" + e.hint
}

// blockedDestinationHint says which setting lets a blocked channel reach its receiver: the
// private address range always, and plain HTTP when the receiver does not use TLS.
func blockedDestinationHint(channel string) string {
	switch name := strings.ToLower(channel); name {
	case "slack", "teams", "sms", "siem", "pagerduty", "opsgenie":
		prefix := "TRSTCTL_NOTIFICATIONS_" + strings.ToUpper(name)
		return ". To allow it, list the receiver's address range in " + prefix + "_ALLOW_PRIVATE_CIDRS (and set " +
			prefix + "_ALLOW_INSECURE_HTTP for a receiver without TLS), then restart the control plane"
	default:
		return ""
	}
}
func (destinationBlockedError) SafeDeliveryClass() string { return "notification_destination_blocked" }

// settledError marks a delivery failure after which nothing can still be
// running on a receiver: either nothing was sent, or the receiver replied (even
// with an error status) and so handled or refused the message. The outbox uses
// it to release its receiver-pending marker for notification destinations; the
// row's retry and failure policy is unchanged. A timeout or reset after the
// request was written is deliberately not settled.
type settledError struct{ err error }

func (e *settledError) Error() string         { return e.err.Error() }
func (e *settledError) Unwrap() error         { return e.err }
func (e *settledError) DeliverySettled() bool { return true }

// Settled marks err as a failure after which no receiver work can be pending.
func Settled(err error) error {
	if err == nil || IsSettled(err) {
		return err
	}
	return &settledError{err: err}
}

// IsSettled reports whether err (or an error it wraps) is settled.
func IsSettled(err error) bool {
	var settled interface{ DeliverySettled() bool }
	return errors.As(err, &settled) && settled.DeliverySettled()
}

// RoutingPolicy is the tenant-scoped severity-to-channel matrix used at dispatch
// time. Channel names are matched against Notifier.Name case-insensitively.
type RoutingPolicy struct {
	TenantID           string
	ID                 string
	ScopeKind          string
	ScopeRef           string
	ChannelsBySeverity map[string][]string
	DefaultChannels    []string
}

// RoutingSelector is the hierarchy location used for automatic routing.
type RoutingSelector struct {
	Workspace string
	OwnerRef  string
	AssetRef  string
}

// EffectiveAlertChannels resolves the channel set for severity. Unknown severity
// values fall back to the low/informational tier, then to DefaultChannels. An
// empty result means the dispatcher should use its back-compat fan-out behavior.
func (p RoutingPolicy) EffectiveAlertChannels(severity string) []string {
	matrix := normalizeChannelMatrix(p.ChannelsBySeverity)
	sev := normalizeSeverity(severity)
	if channels := cleanChannelNames(matrix[sev]); len(channels) > 0 {
		return channels
	}
	if sev != AlertSeverityLow {
		if channels := cleanChannelNames(matrix[AlertSeverityLow]); len(channels) > 0 {
			return channels
		}
	}
	if sev != AlertSeverityInformational {
		if channels := cleanChannelNames(matrix[AlertSeverityInformational]); len(channels) > 0 {
			return channels
		}
	}
	return cleanChannelNames(p.DefaultChannels)
}

// PolicyResolver loads a routing policy under the alert tenant. Implementations
// backed by PostgreSQL must filter by tenant_id and let RLS enforce isolation.
type PolicyResolver interface {
	ResolveNotificationPolicy(ctx context.Context, tenantID, policyID string) (RoutingPolicy, bool, error)
}

// EffectivePolicyResolver is an optional extension implemented by resolvers
// that can choose a policy from the global -> workspace -> owner -> asset
// hierarchy when the producer did not pin a policy UUID.
type EffectivePolicyResolver interface {
	ResolveEffectiveNotificationPolicy(context.Context, string, RoutingSelector) (RoutingPolicy, bool, error)
}

// ChannelResolver loads tenant-authored notification channels at dispatch time.
// Implementations return configured Notifier instances without exposing channel
// credential values to the API response or outbox payload.
type ChannelResolver interface {
	ResolveNotificationChannels(ctx context.Context, tenantID string, names []string) (ChannelSelection, error)
}

// ChannelSelection describes one snapshot. A workspace override hides the
// server destination of the same family even when deliberately disabled.
// Reading the overrides separately from the notifiers could race an update.
type ChannelSelection struct {
	Channels  []Notifier
	Overrides map[string]string // canonical family to opaque workspace revision
}

// ServerChannelBinding identifies a deployment-managed test. It must never
// become a workspace test (or vice versa) between admission and delivery.
const ServerChannelBinding = "process"

// ThresholdNotificationDelivery is one successfully delivered expiry alert on
// one channel. It is keyed by tenant, subject, threshold, and channel.
type ThresholdNotificationDelivery struct {
	TenantID      string
	Subject       string
	ThresholdDays int
	Channel       string
	SentAt        time.Time
}

// ThresholdDedupLedger is the projected read model the dispatcher consults
// before sending an expiry threshold alert to one channel.
type ThresholdDedupLedger interface {
	HasThresholdNotificationOnChannel(ctx context.Context, tenantID, subject string, threshold int, channel string) (bool, error)
	RecordThresholdNotificationOnChannel(ctx context.Context, rec ThresholdNotificationDelivery) error
}

// DeliveryMessage is the notification-safe subset of an outbox message. Keeping
// this type here avoids a notify -> orchestrator import cycle while still binding
// receipts to the exact tenant, destination, receiver key, and payload.
type DeliveryMessage struct {
	TenantID       string
	Destination    string
	IdempotencyKey string
	Payload        []byte
	OutboxID       int64
	Attempts       int
}

// NotificationDeliveryReceipt is the durable evidence for one successful
// channel in one fan-out. Idempotency keys and alert bodies are retained only as
// SHA-256 digests.
type NotificationDeliveryReceipt struct {
	TenantID              string
	ID                    string
	Destination           string
	NotificationKeyDigest string
	PayloadDigest         string
	Channel               string
	OutboxID              *int64
	Attempts              int
	DeliveredAt           time.Time
	RoutingSource         string
	RoutingPolicyID       string
	RoutingPolicyScope    string
	RoutingPolicyDigest   string
}

// DeliveryReceiptLedger is the event-sourced per-channel delivery authority.
// HasNotificationDelivery must fail closed when the id resolves to a receipt with
// different destination/key/payload/channel bindings.
type DeliveryReceiptLedger interface {
	HasNotificationDelivery(context.Context, NotificationDeliveryReceipt) (bool, error)
	RecordNotificationDelivery(context.Context, NotificationDeliveryReceipt) error
}

// Dispatcher fans a notification.* outbox entry out to its registered channels. It is
// the outbox handler for the notification surface: the producer enqueued the Alert in
// the same transaction as the state change that raised it, and this delivers it. One
// failing channel does not suppress the others; a returned error tells the outbox to
// retry (at-least-once).
type Dispatcher struct {
	linkBase      string
	names         NameLookup
	sight         ReaderSight
	expiryOwners  *ExpiryOwners
	channels      []Notifier
	resolver      PolicyResolver
	directory     *store.Store
	channelSource ChannelResolver
	testBindings  ChannelTestBindings
	defaultPolicy RoutingPolicy
	dedup         ThresholdDedupLedger
	deliveries    DeliveryReceiptLedger
	outages       channelOutages
}

// NewDispatcher builds a Dispatcher over the given channels.
func NewDispatcher(channels ...Notifier) *Dispatcher {
	return &Dispatcher{channels: append([]Notifier(nil), channels...)}
}

// Register adds a channel.
func (d *Dispatcher) Register(n Notifier) { d.channels = append(d.channels, n) }

// SetPublicOrigin gives the messages the address of the console, so that their links lead there.
func (d *Dispatcher) SetPublicOrigin(origin string) { d.linkBase = strings.TrimRight(origin, "/") }

// SetPolicyResolver installs the tenant-scoped routing-policy resolver.
func (d *Dispatcher) SetPolicyResolver(r PolicyResolver) { d.resolver = r }

// SetChannelResolver installs the tenant-scoped channel resolver.
func (d *Dispatcher) SetChannelResolver(r ChannelResolver) { d.channelSource = r }

func (d *Dispatcher) SetChannelTestBindings(b ChannelTestBindings) { d.testBindings = b }

// SetDefaultRoutingPolicy installs the policy used when an alert does not name a
// stored routing policy. This preserves old all-channel fan-out when unset.
func (d *Dispatcher) SetDefaultRoutingPolicy(p RoutingPolicy) { d.defaultPolicy = p }

// SetThresholdDedupLedger installs the projected per-threshold delivery ledger.
func (d *Dispatcher) SetThresholdDedupLedger(l ThresholdDedupLedger) { d.dedup = l }

// SetDeliveryReceiptLedger installs the durable per-channel fan-out ledger.
func (d *Dispatcher) SetDeliveryReceiptLedger(l DeliveryReceiptLedger) { d.deliveries = l }

// Close releases credential material held by long-lived channel implementations.
// The server calls it only after its final outbox drain, so no delivery can race a
// credential wipe. Close is deliberately optional on Notifier to keep stateless
// channels small and to preserve the public notification SDK contract.
func (d *Dispatcher) Close() {
	if d == nil {
		return
	}
	for _, channel := range d.channels {
		if closer, ok := channel.(interface{ Close() }); ok {
			closer.Close()
		}
	}
	d.channels = nil
}

// Dispatch decodes an Alert from a notification.* outbox payload and delivers it to
// the effective channel set, accumulating per-channel failures.
func (d *Dispatcher) Dispatch(ctx context.Context, payload []byte) error {
	var alert Alert
	if err := json.Unmarshal(payload, &alert); err != nil {
		return Settled(fmt.Errorf("notify: malformed alert payload: %w", err))
	}
	// Compatibility callers do not have the outbox envelope. Use a deterministic
	// synthetic envelope; the served binary always calls DispatchMessage below.
	return d.dispatchAlert(ctx, DeliveryMessage{
		TenantID: alert.TenantID, Destination: "notification.compat",
		IdempotencyKey: "payload:" + crypto.SHA256Hex(payload), Payload: payload,
	}, alert)
}

// DispatchMessage delivers one fully bound outbox message. The envelope is part
// of every receipt identity, so a reused receiver key with altered payload cannot
// inherit another command's successful channels.
func (d *Dispatcher) DispatchMessage(ctx context.Context, message DeliveryMessage) error {
	if strings.TrimSpace(message.TenantID) == "" || strings.TrimSpace(message.Destination) == "" ||
		strings.TrimSpace(message.IdempotencyKey) == "" || len(message.Payload) == 0 {
		return Settled(fmt.Errorf("notify: delivery message requires tenant, destination, idempotency key, and payload"))
	}
	var alert Alert
	if err := json.Unmarshal(message.Payload, &alert); err != nil {
		return Settled(fmt.Errorf("notify: malformed alert payload: %w", err))
	}
	if alert.TenantID == "" {
		alert.TenantID = message.TenantID
	}
	if alert.TenantID != message.TenantID {
		return Settled(fmt.Errorf("notify: alert tenant does not match outbox tenant"))
	}
	if message.Destination == DestinationExpiryOwner {
		var err error
		if version, followup := strings.CutPrefix(message.IdempotencyKey, ExpiryReopeningPrefix); followup {
			err = d.expiryOwners.resolveReopening(ctx, &alert, version, time.Now().UTC())
		} else {
			err = d.expiryOwners.resolve(ctx, &alert, message, time.Now().UTC())
		}
		if err != nil {
			return Settled(err)
		}
	} else if alert.Kind == KindCertificateExpiry && alert.Recipient != nil {
		return Settled(expiryContactChanged{})
	}
	return d.dispatchAlert(ctx, message, alert)
}

func (d *Dispatcher) dispatchAlert(ctx context.Context, message DeliveryMessage, alert Alert) error {
	// MSP-1: a white-labeled tenant's notifications say "Powered by trstctl".
	// The line comes from the tenant's brand, never from the payload.
	alert.PoweredBy = branding.PoweredByLine(ctx, alert.TenantID)
	alert.LinkBase = d.linkBase
	// The failed host job is shown as the tenant's own number, whichever shape
	// the retained alert was written in (C0543).
	alert = alert.ForTenant(alert.TenantID).WithoutUnassignedContacts()
	alert.OwnerName = d.ownerNameFor(ctx, alert)
	var err error
	if alert.OwnerAddresses, err = d.ownerAddresses(ctx, alert); err != nil {
		return err
	}
	channels, route, err := d.effectiveChannels(ctx, alert)
	// Every channel names the certificate the same way. The addition is made for this
	// delivery only: the queued notice stays as it was written.
	sight := d.sightOf(ctx, alert)
	alert = WithCertificate(ctx, d.directory, alert, sight)
	if !sight.Owners {
		alert.OwnerName = ""
	}
	// The binding authorizes delivery only. Generic webhooks serialize
	// the alert and must never receive an internal routing identifier.
	alert.TestChannelBinding = ""
	// Tenant-authored channels carry credential material for this delivery
	// only (A98); release them after any resolution or delivery outcome.
	defer func() {
		for _, ch := range channels {
			if ephemeral, ok := ch.(interface{ Release() }); ok {
				ephemeral.Release()
			}
		}
	}()
	if err != nil {
		// Channel resolution happens before any send.
		return Settled(err)
	}
	channels = carrying(channels, alert)
	if len(channels) == 0 {
		return noReceiverError{}
	}
	failed := make([]string, 0)
	var receiptBindingConflict bool
	ready := make([]deliveryAttempt, 0, len(channels))
	seenChannels := make(map[string]bool, len(channels))
	for _, ch := range channels {
		channel := normalizeChannelName(ch.Name())
		if channel == "" || seenChannels[channel] {
			continue
		}
		seenChannels[channel] = true
		receipt := notificationDeliveryReceipt(message, channel)
		receipt.RoutingSource = route.source
		receipt.RoutingPolicyID = route.policyID
		receipt.RoutingPolicyScope = route.policyScope
		receipt.RoutingPolicyDigest = route.policyDigest
		delivered, err := d.deliveryAlreadyRecorded(ctx, receipt)
		if err != nil {
			var conflict notificationReceiptBindingError
			receiptBindingConflict = receiptBindingConflict || errors.As(err, &conflict)
			failed = append(failed, ch.Name()+": delivery receipt check: "+err.Error())
			continue
		}
		if delivered {
			// A crash may have landed the generic receipt before the older expiry
			// threshold projection. Heal that secondary dedup fact without resending.
			thresholdRecorded, thresholdErr := d.thresholdAlreadySent(ctx, alert, channel)
			if thresholdErr != nil {
				failed = append(failed, ch.Name()+": threshold dedup check: "+thresholdErr.Error())
				continue
			}
			if !thresholdRecorded {
				thresholdErr = d.recordThresholdSent(ctx, alert, channel, time.Now().UTC())
			}
			if thresholdErr != nil {
				failed = append(failed, ch.Name()+": threshold dedup record: "+thresholdErr.Error())
			}
			continue
		}
		skip, err := d.thresholdAlreadySent(ctx, alert, channel)
		if err != nil {
			failed = append(failed, ch.Name()+": dedup check: "+err.Error())
			continue
		}
		if skip {
			continue
		}
		ready = append(ready, deliveryAttempt{notifier: ch, receipt: receipt})
	}

	// Fan-out is a bounded bulkhead. All advertised channel families fit in one
	// wave, while tenant-authored overflow waits in the local bounded worker set.
	// A hung first receiver therefore cannot consume the parent outbox deadline
	// before later healthy receivers are even attempted (AN-7).
	const (
		maxParallelChannels = 16
		perChannelTimeout   = 5 * time.Second
	)
	words := d.wordings(ctx, alert)
	type channelResult struct {
		index      int
		err        error
		settled    bool
		beforeSend bool
		trace      *netsec.SendTrace
	}
	results := make(chan channelResult, len(ready))
	jobs := make(chan int)
	workerCount := len(ready)
	if workerCount > maxParallelChannels {
		workerCount = maxParallelChannels
	}
	var workers sync.WaitGroup
	workers.Add(workerCount)
	for range workerCount {
		go func() {
			defer workers.Done()
			for index := range jobs {
				channelCtx, cancel := context.WithTimeout(ctx, perChannelTimeout)
				channelCtx, sent := netsec.TraceSend(channelCtx)
				attempt := ready[index]
				var err error
				worded := words.forChannel(attempt.notifier.Name())
				if channel, ok := attempt.notifier.(DeliveryNotifier); ok {
					err = channel.NotifyDelivery(channelCtx, worded, attempt.receipt)
				} else {
					err = attempt.notifier.Notify(channelCtx, worded)
				}
				cancel()
				// An error status, a refusal before the request was written, or a
				// connect-phase failure leaves nothing pending on the receiver.
				before := sent.BeforeSend(err)
				results <- channelResult{index: index, err: err, settled: IsSettled(err) || before, beforeSend: before, trace: sent}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for index := range ready {
			jobs <- index
		}
	}()
	workers.Wait()
	close(results)

	byIndex := make([]error, len(ready))
	traces := make([]*netsec.SendTrace, len(ready))
	unsettled := false
	allBeforeSend := len(ready) > 0
	for result := range results {
		allBeforeSend = allBeforeSend && result.beforeSend
		byIndex[result.index] = result.err
		traces[result.index] = result.trace
		if result.err != nil && !result.settled {
			unsettled = true
		}
	}
	blocked := 0
	blockedHint := ""
	var firstFacts FailureFacts
	var allFacts []FailureFacts
	now := time.Now()
	for index, attempt := range ready {
		ch := attempt.notifier
		if err := byIndex[index]; err != nil {
			if RedactedPolicyRefusal(err) != nil {
				blocked++
				if blockedHint == "" {
					blockedHint = blockedDestinationHint(ch.Name())
				}
				failed = append(failed, ch.Name()+": destination blocked by outbound policy")
				continue
			}
			failed = append(failed, ch.Name()+": "+err.Error())
			facts := classifyChannelFailure(ch.Name(), err, traces[index])
			allFacts = append(allFacts, facts)
			if firstFacts.Channel == "" || (firstFacts.Class == "" && facts.Class != "") {
				firstFacts = facts
			}
			continue
		}
		d.outages.ended(message.TenantID, normalizeChannelName(ch.Name()))
		attempt.receipt.DeliveredAt = now
		if err := d.recordDelivery(ctx, attempt.receipt); err != nil {
			failed = append(failed, ch.Name()+": delivery receipt: "+err.Error())
			continue
		}
		if err := d.recordThresholdSent(ctx, alert, normalizeChannelName(ch.Name()), now); err != nil {
			failed = append(failed, ch.Name()+": dedup record: "+err.Error())
		}
	}
	if len(failed) > 0 {
		// Other eligible channels have still been attempted. Persist the
		// actionable local cause without copying transport errors or secrets.
		var out error
		if receiptBindingConflict {
			out = notificationReceiptBindingError{}
		} else if blocked == len(failed) {
			// A simultaneous receipt, timeout or transport failure still needs
			// investigation. Do not label a mixed failure as a policy rejection.
			out = destinationBlockedError{beforeSend: allBeforeSend, hint: blockedHint}
		} else {
			out = newChannelFailure(fmt.Sprintf("notify: %d channel(s) failed: %s", len(failed), strings.Join(failed, "; ")), firstFacts, allFacts)
			for _, facts := range allFacts {
				d.reportFailingChannel(ctx, message, alert, deliveredNotifiers(ready, byIndex), facts)
			}
		}
		if !unsettled {
			return Settled(out)
		}
		return out
	}
	return nil
}

type deliveryAttempt struct {
	notifier Notifier
	receipt  NotificationDeliveryReceipt
}

// deliveredNotifiers are the channels of this fan-out that accepted the alert.
func deliveredNotifiers(ready []deliveryAttempt, byIndex []error) []Notifier {
	var out []Notifier
	for index, attempt := range ready {
		if byIndex[index] == nil {
			out = append(out, attempt.notifier)
		}
	}
	return out
}

func notificationDeliveryReceipt(message DeliveryMessage, channel string) NotificationDeliveryReceipt {
	keyDigest := crypto.SHA256Hex([]byte(message.IdempotencyKey))
	payloadDigest := crypto.SHA256Hex(message.Payload)
	id := "notification.delivery:" + crypto.SHA256Hex([]byte(
		message.TenantID+"\x00"+message.Destination+"\x00"+keyDigest+"\x00"+channel))
	var outboxID *int64
	if message.OutboxID != 0 {
		value := message.OutboxID
		outboxID = &value
	}
	return NotificationDeliveryReceipt{
		TenantID: message.TenantID, ID: id, Destination: message.Destination,
		NotificationKeyDigest: keyDigest, PayloadDigest: payloadDigest, Channel: channel,
		OutboxID: outboxID, Attempts: message.Attempts,
	}
}

func (d *Dispatcher) deliveryAlreadyRecorded(ctx context.Context, rec NotificationDeliveryReceipt) (bool, error) {
	if d.deliveries == nil {
		return false, nil
	}
	return d.deliveries.HasNotificationDelivery(ctx, rec)
}

func (d *Dispatcher) recordDelivery(ctx context.Context, rec NotificationDeliveryReceipt) error {
	if d.deliveries == nil {
		return nil
	}
	return d.deliveries.RecordNotificationDelivery(ctx, rec)
}

func (d *Dispatcher) thresholdAlreadySent(ctx context.Context, alert Alert, channel string) (bool, error) {
	subject, ok := alert.thresholdDedupSubject()
	if !ok || d.dedup == nil {
		return false, nil
	}
	return d.dedup.HasThresholdNotificationOnChannel(ctx, alert.TenantID, subject, *alert.ThresholdDays, channel)
}

func (d *Dispatcher) recordThresholdSent(ctx context.Context, alert Alert, channel string, at time.Time) error {
	subject, ok := alert.thresholdDedupSubject()
	if !ok || d.dedup == nil {
		return nil
	}
	return d.dedup.RecordThresholdNotificationOnChannel(ctx, ThresholdNotificationDelivery{
		TenantID: alert.TenantID, Subject: subject, ThresholdDays: *alert.ThresholdDays,
		Channel: channel, SentAt: at,
	})
}

func (a Alert) thresholdDedupSubject() (string, bool) {
	if a.Kind != KindCertificateExpiry || a.ThresholdDays == nil || strings.TrimSpace(a.TenantID) == "" {
		return "", false
	}
	subject := strings.TrimSpace(a.CertificateID)
	if subject == "" {
		subject = strings.TrimSpace(a.Subject)
	}
	if subject == "" {
		return "", false
	}
	// The group and personal sends have independent receipts, including
	// when both travel over the same email channel at the same threshold.
	if a.Recipient != nil {
		subject += "/recipient/" + a.Recipient.Subject
		// The same person can be assigned again after a transfer. They
		// need a new link, while retries of this request still collapse.
		if a.Response != nil {
			if ref := a.Response.AssignmentRef(a.TenantID); ref != "" {
				subject += "/assignment/" + ref
			}
		}
	}
	return subject, true
}

// routingEvidence describes the selection that produced this dispatch's channel
// set. It is retained only after a channel succeeds, without copying receiver
// endpoints, credentials, owner contacts, or mutable policy labels.
type routingEvidence struct {
	source, policyID, policyScope, policyDigest string
}

func policyRoutingEvidence(source string, p RoutingPolicy) routingEvidence {
	// RoutingPolicy contains only the routing matrix and its tenant/scope binding.
	// JSON sorts map keys, so the digest does not depend on Go map iteration.
	payload, _ := json.Marshal(p)
	return routingEvidence{source: source, policyID: p.ID, policyScope: p.ScopeKind,
		policyDigest: crypto.SHA256Hex(payload)}
}

func (d *Dispatcher) effectiveChannels(ctx context.Context, alert Alert) ([]Notifier, routingEvidence, error) {
	route := routingEvidence{source: "all_channels"}
	// A notice addressed to one person (A258-L2) goes only to the channels
	// that address people; routing policy does not widen it to the rest.
	if alert.Recipient != nil {
		var channels []Notifier
		for _, ch := range d.channels {
			if alert.Kind == KindCertificateExpiry && ch.Name() != "email" {
				continue
			}
			if rc, ok := ch.(RecipientChannel); ok && rc.AddressesRecipients() {
				channels = append(channels, ch)
			}
		}
		return channels, routingEvidence{source: "named_recipient"}, nil
	}
	// A channel test and a scheduled report notice (A103) each name exactly
	// one channel; routing policy does not widen or redirect them.
	if (alert.Kind == KindNotificationChannelTest || alert.Kind == KindComplianceReportReady) && strings.TrimSpace(alert.TargetChannel) != "" {
		requested := []string{alert.TargetChannel}
		channels, overrides, err := d.resolveChannels(ctx, alert.TenantID, requested)
		if err != nil {
			return channels, route, err
		}
		if alert.Kind == KindNotificationChannelTest {
			want := d.testBindings.For(alert.TargetChannel)
			if revision, exists := overrides[normalizeChannelName(alert.TargetChannel)]; exists {
				want = revision
			}
			// A legacy deployment-only dispatcher can accept direct calls
			// with no workspace resolver and no durable command. On the
			// served path an unbound test must be reviewed and reissued.
			if (d.channelSource != nil || alert.TestChannelBinding != "" || alert.OperationID != "") && alert.TestChannelBinding != want {
				return channels, route, testDestinationChanged{}
			}
		}
		if len(missingChannelNames(requested, channels)) != 0 {
			return channels, route, noReceiverError{missing: fmt.Sprintf("notify: channel %q is not configured", alert.TargetChannel)}
		}
		if alert.Kind == KindComplianceReportReady {
			return channels, routingEvidence{source: "report_schedule"}, nil
		}
		return channels, routingEvidence{source: "channel_test"}, nil
	}
	var names []string
	if alert.RoutingPolicyID != "" && d.resolver != nil {
		policy, ok, err := d.resolver.ResolveNotificationPolicy(ctx, alert.TenantID, alert.RoutingPolicyID)
		if err != nil {
			return nil, route, fmt.Errorf("notify: resolve routing policy: %w", err)
		}
		if ok {
			names = policy.EffectiveAlertChannels(alert.Severity)
			if len(names) > 0 {
				route = policyRoutingEvidence("explicit_policy", policy)
			}
		}
	}
	if len(names) == 0 && strings.TrimSpace(alert.RoutingPolicyID) == "" {
		if resolver, ok := d.resolver.(EffectivePolicyResolver); ok {
			policy, found, err := resolver.ResolveEffectiveNotificationPolicy(ctx, alert.TenantID, routingSelectorForAlert(alert))
			if err != nil {
				return nil, route, fmt.Errorf("notify: resolve effective routing policy: %w", err)
			}
			if found {
				names = policy.EffectiveAlertChannels(alert.Severity)
				if len(names) > 0 {
					route = policyRoutingEvidence("inherited_policy", policy)
				}
			}
		}
	}
	if len(names) == 0 && d.defaultPolicy.hasRoutes() {
		names = d.defaultPolicy.EffectiveAlertChannels(alert.Severity)
		if len(names) > 0 {
			route = policyRoutingEvidence("default_policy", d.defaultPolicy)
		}
	}
	if alert.Kind == KindUnexpectedIssuance && len(names) > 0 {
		var err error
		if names, err = d.ownerChannelsOnTop(ctx, alert, names); err != nil {
			return nil, route, err
		}
	}
	channels, _, err := d.resolveChannels(ctx, alert.TenantID, names)
	if err != nil {
		return channels, route, err
	}
	if missing := missingChannelNames(names, channels); len(missing) > 0 {
		return channels, route, noReceiverError{missing: "notify: requested channel(s) are not configured: " + strings.Join(missing, ", ")}
	}
	return channels, route, nil
}

// ownerChannelsOnTop adds to names the channels of each owner's own rule.
func (d *Dispatcher) ownerChannelsOnTop(ctx context.Context, alert Alert, names []string) ([]string, error) {
	resolver, ok := d.resolver.(EffectivePolicyResolver)
	if !ok {
		return names, nil
	}
	for _, id := range append([]string{alert.OwnerID}, alert.MoreOwnerIDs...) {
		if strings.TrimSpace(id) == "" {
			continue
		}
		policy, found, err := resolver.ResolveEffectiveNotificationPolicy(ctx, alert.TenantID, RoutingSelector{OwnerRef: "owner/" + id})
		if err != nil {
			return nil, fmt.Errorf("notify: resolve the routing policy of an owner: %w", err)
		}
		if found && policy.ScopeKind == "owner" {
			names = cleanChannelNames(append(names, policy.EffectiveAlertChannels(alert.Severity)...))
		}
	}
	return names, nil
}

func routingSelectorForAlert(alert Alert) RoutingSelector {
	selector := RoutingSelector{}
	switch alert.Kind {
	case KindCertificateExpiry, KindRenewalFailed, KindRenewalRecovered, KindRevokedInService, KindAgentOffline, KindCertificateEnded, KindDeliveryFailed, KindCAReplacement:
		selector.Workspace = "certificate-lifecycle"
	default:
		selector.Workspace = "trust-operations"
	}
	// The alarm about a certificate that nobody ordered keeps the route of those who
	// watch; the owners' rules add to it (ownerChannelsOnTop).
	if id := strings.TrimSpace(alert.OwnerID); id != "" && alert.Kind != KindUnexpectedIssuance {
		selector.OwnerRef = "owner/" + id
	}
	// A renewal failure belongs to the lifecycle identity. Its certificate
	// fields are historical evidence and must not displace an identity route.
	if (alert.Kind == KindRenewalFailed || alert.Kind == KindRenewalRecovered) && strings.TrimSpace(alert.IdentityID) != "" {
		selector.AssetRef = "identity/" + strings.TrimSpace(alert.IdentityID)
		return selector
	}
	if id := strings.TrimSpace(alert.CertificateID); id != "" {
		selector.AssetRef = "certificate/" + id
	} else if id := strings.TrimSpace(alert.IdentityID); id != "" {
		selector.AssetRef = "identity/" + id
	}
	return selector
}

func missingChannelNames(requested []string, channels []Notifier) []string {
	if len(requested) == 0 {
		return nil
	}
	configured := make(map[string]bool, len(channels))
	for _, channel := range channels {
		if channel != nil {
			configured[normalizeChannelName(channel.Name())] = true
		}
	}
	var missing []string
	for _, name := range cleanChannelNames(requested) {
		if !configured[name] {
			missing = append(missing, name)
		}
	}
	return missing
}

// resolveChannels applies the same precedence as the workspace catalog.
// Return every built notifier even on error so dispatchAlert can release it.
func (d *Dispatcher) resolveChannels(ctx context.Context, tenantID string, names []string) ([]Notifier, map[string]string, error) {
	server := d.channelsByName(names)
	if d.channelSource == nil {
		return server, nil, nil
	}
	selected, err := d.channelSource.ResolveNotificationChannels(ctx, tenantID, names)
	if err != nil {
		return selected.Channels, nil, fmt.Errorf("notify: resolve tenant channels: %w", err)
	}
	out := selected.Channels
	for _, ch := range server {
		if _, hidden := selected.Overrides[normalizeChannelName(ch.Name())]; !hidden {
			out = append(out, ch)
		}
	}
	return out, selected.Overrides, nil
}

func (d *Dispatcher) channelsByName(names []string) []Notifier {
	if len(names) == 0 {
		return append([]Notifier(nil), d.channels...)
	}
	wanted := make(map[string]bool, len(names))
	for _, name := range names {
		wanted[normalizeChannelName(name)] = true
	}
	var out []Notifier
	for _, ch := range d.channels {
		if wanted[normalizeChannelName(ch.Name())] {
			out = append(out, ch)
		}
	}
	return out
}

func (p RoutingPolicy) hasRoutes() bool {
	return len(p.ChannelsBySeverity) > 0 || len(p.DefaultChannels) > 0
}

func normalizeSeverity(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case AlertSeverityCritical:
		return AlertSeverityCritical
	case AlertSeverityWarning:
		return AlertSeverityWarning
	case AlertSeverityInformational:
		return AlertSeverityInformational
	default:
		return AlertSeverityLow
	}
}

func normalizeChannelMatrix(in map[string][]string) map[string][]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][]string, len(in))
	for severity, channels := range in {
		sev := normalizeSeverity(severity)
		out[sev] = append(out[sev], channels...)
	}
	return out
}

func cleanChannelNames(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, name := range in {
		name = normalizeChannelName(name)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	return out
}

func normalizeChannelName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	compact := strings.NewReplacer(" ", "", "-", "", "_", "").Replace(name)
	switch compact {
	case "teams", "microsoftteams", "msftteams", "msteams":
		return "msteams"
	default:
		return name
	}
}

// ContainmentReferences lets the responder find the affected identity, the
// exact leaf and the failed host action. Never forward the full outbox alert
// to a paging service. It also carries internal dispatch and caller metadata.
type ContainmentReferences struct {
	IdentityID             string `json:"identity_id,omitempty"`
	CertificateFingerprint string `json:"certificate_fingerprint,omitempty"`
	DeploymentReceiptID    string `json:"deployment_receipt_id,omitempty"`
}

// ContainmentReferences limits the additional fields to failed host stops.
// Other alerts can carry historical receipt data with a different meaning.
func (a Alert) ContainmentReferences() *ContainmentReferences {
	if a.Kind != KindEndpointContainmentFailed {
		return nil
	}
	return &ContainmentReferences{
		IdentityID: a.IdentityID, CertificateFingerprint: a.CertificateFingerprint,
		DeploymentReceiptID: a.DeploymentReceiptID,
	}
}

// TimeText is a time as a notice gives it. Its reader may be in another zone, so it names
// the zone that it uses.
func TimeText(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 UTC") }

// FormatMessage renders an alert as a short human-readable line for chat/email
// channels. It is deliberately plain text so every channel can reuse it.
func FormatMessage(a Alert) string {
	if a.Kind == KindApprovalRequest && strings.Contains(a.Detail, "\n") {
		// The detail says who asks for what, one fact to a line. The subject is
		// only the internal resource identifier the approval is bound to.
		return "Approval requested: " + a.Detail + linkAfter(a, "\n")
	}
	if (a.Kind == KindOwnershipRoleRequest || a.Kind == KindKeyCompromised || a.Kind == KindCompromiseDeclared || a.Kind == KindEmergencyCertificate ||
		a.Kind == KindProviderAccess || a.Kind == KindSitesHandedOver || a.Kind == KindSigningKeyStopped || a.Kind == KindAccessReviewWaiting || a.Kind == KindCaseHoldEnded) && a.Detail != "" {
		// Whole sentences: who asks for what, and what to do.
		return a.Detail + linkAfter(a, " — ")
	}
	if a.Kind == KindUrgentRisk && strings.Contains(a.Detail, "\n") {
		// A message that ends a scan lists its findings one to a line under its summary.
		line := "Urgent risks: " + a.Subject
		if owner := ownerLabel(a); owner != "" {
			line += " — owner " + owner
		}
		return line + "\n" + a.Detail + linkAfter(a, "\n")
	}
	var b strings.Builder
	switch a.Kind {
	case KindRenewalFailed, KindRenewalRecovered:
		if a.Headline != "" {
			b.WriteString(a.Headline)
			break
		}
		if a.Kind == KindRenewalFailed {
			b.WriteString("Certificate renewal attempt failed")
		} else {
			b.WriteString("Certificate renewal recovered")
		}
	case KindCertificateExpiry:
		b.WriteString("Certificate expiring")
	case KindRevokedInService:
		if a.NotAfter.IsZero() {
			b.WriteString("A revoked certificate is still in service")
		} else {
			b.WriteString("A revoked certificate expired while still in service")
		}
	case KindUnexpectedIssuance:
		b.WriteString("Unexpected certificate issuance")
	case KindCredentialDrift:
		b.WriteString("Credential drift")
	case KindHostFileChanged:
		b.WriteString("An installed certificate or key file changed on a host")
	case KindHoneyTokenTriggered:
		b.WriteString("Decoy credential was used")
	case KindHoneyTokenWatchGap:
		b.WriteString("A decoy credential is not being watched")
	case KindScopedSyncDeliveryFailed:
		b.WriteString("A scoped secret sync could not deliver a key")
	case KindSecretChangedOutside:
		b.WriteString("A secret was changed outside trstctl")
	case KindPolicyDrift:
		b.WriteString("Local settings differ from a central release")
	case KindCMDBConflict:
		b.WriteString("A ServiceNow record needs a decision")
	case KindTargetRefuses:
		b.WriteString("A target keeps refusing trstctl")
	case KindEndpointContainmentFailed:
		b.WriteString("Emergency endpoint containment failed")
	case KindAgentResultNotRecorded:
		b.WriteString("The result of an agent job could not be recorded")
	case KindHeldKeyNotProven:
		b.WriteString("A host did not prove that it holds a key it reported")
	case KindAgentKeyReused:
		b.WriteString("The key of an agent is in two places")
	case KindAgentOffline:
		b.WriteString("An agent that renews certificates is offline")
	case KindValidationRecordLeft:
		b.WriteString("A validation record is still in DNS")
	case KindRevocationRefused:
		b.WriteString("A CA refused to revoke a certificate")
	case KindCAReplacement:
		b.WriteString("The CA asks to replace a certificate")
	case KindDeliveryFailed:
		b.WriteString("Certificate delivery failed")
	case KindCertificateEnded:
		b.WriteString("Certificates ended while nobody was warned")
	case KindApprovalRequest:
		b.WriteString("Approval requested")
	case KindOwnershipRoleRequest:
		b.WriteString("Responsibility")
	case KindAccessReviewWaiting:
		b.WriteString("Access review")
	case KindCaseHoldEnded:
		b.WriteString("A legal hold was ended")
	case KindEmergencyCertificate:
		b.WriteString("Emergency certificate issued")
	case KindCompromiseDeclared:
		b.WriteString("Revoked for compromise")
	case KindKeyCompromised:
		b.WriteString("A certificate's private key was compromised")
	case KindSitesHandedOver:
		b.WriteString("Sites were handed over")
	case KindOwnershipReattestation:
		b.WriteString("An owner record needs a confirmation")
	case KindEmergencyAccess:
		b.WriteString("Emergency access opened without approval")
	case KindSigningKeyStopped:
		b.WriteString("A signing key was switched off")
	case KindEmergencyRespondersChanged:
		b.WriteString("Emergency responders changed")
	case KindSessionRiskAlert:
		b.WriteString("Risky command in a privileged session")
	case KindRecordingIncomplete:
		b.WriteString("Privileged session recording is incomplete")
	case KindCheckoutRotationBlocked:
		b.WriteString("A checked-out credential could not be retired")
	case KindSessionAccountRotationBlocked:
		b.WriteString("A web console account could not be rotated after its session")
	case KindEndpointVerificationFailed:
		// The wording is chosen to be unmistakable at 3am. "Verification
		// failed" would read as a tooling problem; this says what is actually
		// true of production traffic right now.
		b.WriteString("Endpoint is serving the wrong certificate")
	case KindEndpointUnreachable:
		b.WriteString("Endpoint could not be reached for verification")
	case KindCAHorizon:
		b.WriteString("CA hierarchy expiry horizon")
	case KindCAValidityCompression:
		b.WriteString("CA horizon is compressing leaf validity")
	case KindComplianceReportReady:
		b.WriteString("Scheduled report signed and archived")
	default:
		b.WriteString("trstctl alert")
		if a.Kind != "" {
			b.WriteString(" (" + a.Kind + ")")
		}
	}
	if a.Subject != "" {
		b.WriteString(": " + a.Subject)
	}
	if a.Place != "" {
		b.WriteString(" at " + flattenText(a.Place))
	}
	if a.Serial != "" {
		b.WriteString(" [serial " + a.Serial + "]")
	}
	// The vantage is part of the claim, not decoration: a local divergence
	// means the serving host itself disagrees, a relay one means clients cannot
	// get the right certificate, and an operator triages those differently.
	if a.Vantage != "" {
		b.WriteString(" [" + a.Vantage + " vantage]")
	}
	if a.Mismatch != "" {
		b.WriteString(" [" + a.Mismatch + "]")
	}
	if !a.NotAfter.IsZero() {
		// A date alone can be a day off for the responder, and says nothing about a
		// certificate that lives for hours. A CA's end is planned years ahead.
		end := TimeText(a.NotAfter)
		if a.Kind == KindCAHorizon || a.Kind == KindCAValidityCompression {
			end = a.NotAfter.UTC().Format("2006-01-02 UTC")
		}
		b.WriteString(" — not after " + end)
	}
	if owner := ownerLabel(a); owner != "" {
		b.WriteString(" — owner " + owner)
	}
	if refs := a.ContainmentReferences(); refs != nil {
		if refs.IdentityID != "" {
			name := refs.IdentityID
			if a.IdentityName != "" {
				name = flattenText(a.IdentityName)
			}
			b.WriteString(" [identity " + name + "]")
		}
		if refs.CertificateFingerprint != "" {
			b.WriteString(" [certificate SHA-256 " + refs.CertificateFingerprint + "]")
		}
		if refs.DeploymentReceiptID != "" {
			b.WriteString(" [receipt " + refs.DeploymentReceiptID + "]")
		}
	}
	if a.Detail != "" {
		b.WriteString(" — " + a.Detail)
	}
	// A link to the recording's page stands for its path.
	if a.RecordingPath != "" && !strings.Contains(a.Link, a.RecordingPath) {
		b.WriteString(" — recording: " + a.RecordingPath)
	}
	if a.Kind == KindCertificateExpiry {
		if link := CertificateLink(a); link != "" {
			b.WriteString(" — " + link)
		}
	}
	return b.String() + linkAfter(a, " — ")
}

// linkAfter is the way to the page, set off from what stands before it.
func linkAfter(a Alert, separator string) string {
	if a.Link == "" {
		return ""
	}
	return separator + a.Link
}

// CertificateLink says where a person finds the certificate of an alert in the console: the
// whole address when the installation knows its public address, otherwise the page and what
// to look for in words, because a path alone leads nowhere from a mail or a chat.
func CertificateLink(a Alert) string {
	if a.CertificateID == "" {
		return ""
	}
	if a.LinkBase != "" {
		return "open " + a.LinkBase + "/certificates/" + a.CertificateID
	}
	if a.Serial != "" {
		return "in the console, open Certificates and search for serial number " + a.Serial
	}
	return "in the console, open Certificates and search for its name"
}

func ownerLabel(a Alert) string {
	if a.OwnerEmail != "" && a.OwnerName != "" {
		return a.OwnerName + " <" + a.OwnerEmail + ">"
	}
	if a.OwnerEmail != "" {
		return a.OwnerEmail
	}
	if a.OwnerName != "" {
		return a.OwnerName
	}
	if a.Response != nil {
		// A personal request is queued without names (see ExpiryRequest). Its text
		// already says what the reader owns, and a bare ID tells them nothing.
		return ""
	}
	if _, err := uuid.Parse(a.OwnerID); err == nil {
		return ""
	}
	return a.OwnerID
}

// ownerNameFor is the name to give the reader where a queued alert holds only the owner record's
// ID, as the last warning of an unanswered request does.
func (d *Dispatcher) ownerNameFor(ctx context.Context, a Alert) string {
	if a.OwnerName != "" || a.OwnerEmail != "" || a.OwnerID == "" || a.Response != nil || d.expiryOwners == nil || d.expiryOwners.store == nil {
		return a.OwnerName
	}
	owner, err := d.expiryOwners.store.GetOwner(ctx, a.TenantID, a.OwnerID)
	if store.IsNotFound(err) {
		return "a deleted owner record"
	}
	if err != nil {
		// The alert matters more than the name of its owner.
		return ""
	}
	return owner.Name
}

// Conform exercises a Notifier: it must report a name and deliver a well-formed alert
// without error. A channel plugin self-validates by passing this (the role connector
// conformance plays for deployment connectors).
func Conform(ctx context.Context, n Notifier) error {
	if n == nil {
		return fmt.Errorf("notify: Conform: nil notifier")
	}
	if n.Name() == "" {
		return fmt.Errorf("notify: Conform: notifier reports no name")
	}
	alert := Alert{
		Kind:     KindCertificateExpiry,
		TenantID: "t-conformance",
		Subject:  "cn=conformance.example",
		Detail:   "notification conformance probe",
	}
	if err := n.Notify(ctx, alert); err != nil {
		return fmt.Errorf("notify: channel %q failed to deliver a valid alert: %w", n.Name(), err)
	}
	return nil
}
