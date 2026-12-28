// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"unicode"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/outboundcred"
	"trstctl.com/trstctl/internal/secrettext"
)

// authorizeAuditFeedRequest sets the collector's credential header. A provider
// it does not name is refused before anything is sent: posting the batch
// without credentials would fail at the collector, or reach one that accepts
// anonymous writes.
func authorizeAuditFeedRequest(req *http.Request, provider, scheme, batchID string, token []byte) error {
	if scheme != "" && provider != auditsink.ProviderElastic {
		return orchestrator.DefiniteNoEffect(fmt.Errorf("server: audit feed provider %q has no %q credential scheme", provider, scheme))
	}
	switch provider {
	case auditsink.ProviderSplunkHEC:
		req.Header.Set("Authorization", secrettext.Prefixed("Splunk ", token))
		req.Header.Set("X-Splunk-Request-Channel", batchID)
	case auditsink.ProviderSentinel:
		req.Header.Set("Authorization", secrettext.Prefixed("Bearer ", token))
		req.Header.Set("x-ms-client-request-id", batchID)
	case auditsink.ProviderElastic:
		// P5-L4: an Elasticsearch feed presents its credential as an API key
		// (the default), with basic auth (the reference holds user:password)
		// or as a bearer token.
		switch scheme {
		case "":
			req.Header.Set("Authorization", secrettext.Prefixed("ApiKey ", token))
		case "basic":
			if bytes.IndexByte(token, ':') < 1 {
				return orchestrator.DefiniteNoEffect(fmt.Errorf("server: a basic-auth audit feed credential must be user:password"))
			}
			encoded := make([]byte, base64.StdEncoding.EncodedLen(len(token)))
			base64.StdEncoding.Encode(encoded, token)
			req.Header.Set("Authorization", secrettext.Prefixed("Basic ", encoded))
			secret.Wipe(encoded)
		case "bearer":
			req.Header.Set("Authorization", secrettext.Prefixed("Bearer ", token))
		default:
			return orchestrator.DefiniteNoEffect(fmt.Errorf("server: audit feed credential scheme %q is not api_key, basic or bearer", scheme))
		}
	default:
		return orchestrator.DefiniteNoEffect(fmt.Errorf("server: audit feed provider %q has no credential scheme", provider))
	}
	return nil
}

// feedFailure carries the fixed reason of a failed delivery to the queue, which would
// otherwise record only that a delivery failed.
type feedFailure struct{ cause error }

func (f feedFailure) Error() string             { return f.cause.Error() }
func (f feedFailure) Unwrap() error             { return f.cause }
func (f feedFailure) SafeDeliveryClass() string { return auditsink.FailureReason(f.cause) }

func (d *issuanceDispatcher) handleAuditFeedBatch(ctx context.Context, message orchestrator.Message) error {
	err := d.deliverAuditFeedBatch(ctx, message)
	if err == nil {
		return nil
	}
	if d.logger != nil {
		// The reason only: the error can name the address and the credential reference.
		d.logger.Warn("audit feed delivery failed", slog.String("tenant_id", message.TenantID),
			slog.String("reason", auditsink.FailureReason(err)), slog.String("destination", message.Destination),
			slog.String("delivery", message.IdempotencyKey))
	}
	return feedFailure{cause: err}
}

func (d *issuanceDispatcher) deliverAuditFeedBatch(ctx context.Context, message orchestrator.Message) error {
	if d.orch == nil {
		return fmt.Errorf("server: audit feed orchestrator is unavailable")
	}
	var batch auditsink.FeedBatch
	if err := json.Unmarshal(message.Payload, &batch); err != nil {
		return fmt.Errorf("server: decode audit feed batch: %w", err)
	}
	wantDestination, ok := orchestrator.AuditFeedDestination(batch.Provider)
	if !ok || wantDestination != message.Destination || batch.BatchID == "" ||
		batch.DestinationID == "" || batch.EndpointURL == "" || (batch.TokenRef == "" && batch.Provider != auditsink.ProviderSyslog) ||
		len(batch.Records) == 0 || batch.StartSequence != batch.Records[0].Sequence ||
		batch.EndSequence != batch.Records[len(batch.Records)-1].Sequence || batch.ChainHead == "" {
		// Retrying cannot repair the batch's own authority; nothing was sent.
		return orchestrator.DefiniteNoEffect(fmt.Errorf("server: audit feed batch authority is incomplete or mismatched"))
	}
	if d.audit == nil {
		return fmt.Errorf("server: collector source reader is unavailable")
	}
	// A batch that was queued before its feed's settings changed is not sent.
	if superseded, err := d.auditFeedSuperseded(ctx, message.TenantID, batch); err != nil {
		return err
	} else if superseded {
		return d.orch.RecordAuditFeedFailed(ctx, message.TenantID, batch, message.IdempotencyKey, auditsink.FailureSuperseded)
	}
	// CR-008: the feed's credential references resolve only for this tenant's
	// audit feeds, toward the origins the operator bound them to.
	ctx = d.outboundCredentialScope(ctx, message.TenantID, outboundcred.IntegrationAuditFeed)
	head, err := audit.VerifyChainFrom(batch.PrevHash, batch.Records)
	if err != nil || head != batch.ChainHead {
		return fmt.Errorf("server: collector commitment changed")
	}
	readable, err := d.audit.CollectorDetails(ctx, message.TenantID, batch.Records)
	if err != nil {
		return fmt.Errorf("server: collector source unavailable: %w", err)
	}
	sent, err := d.auditFeedAsSent(ctx, message.TenantID, batch)
	if err != nil {
		return err
	}
	if batch.Provider == auditsink.ProviderSyslog {
		var framed bytes.Buffer
		if err := auditsink.WriteCollectorBatchWithReadable(&framed, sent, readable); err != nil {
			return fmt.Errorf("server: encode audit feed batch: %w", err)
		}
		defer secret.Wipe(framed.Bytes())
		requestID, err := deliverSyslogBatch(ctx, batch, framed.Bytes(), d.tenantPrivateEgressCeiling)
		if err != nil {
			return err
		}
		if err := d.orch.RecordAuditFeedDelivered(ctx, message.TenantID, batch, message.IdempotencyKey, requestID); err != nil {
			return fmt.Errorf("server: record audit feed delivery receipt: %w", err)
		}
		return nil
	}
	client, err := tenantCloudHTTPClient(batch.EndpointURL, batch.AllowPrivateEndpoint, batch.PrivateEgressCIDRs, d.tenantPrivateEgressCeiling)
	if err != nil {
		return fmt.Errorf("server: audit feed endpoint rejected: %w", err)
	}
	tokenBytes, err := resolveBoundCredentialBytesRef(ctx, batch.TokenRef, client)
	if err != nil {
		return fmt.Errorf("server: resolve audit feed credential reference: %w", err)
	}
	defer secret.Wipe(tokenBytes)
	var body bytes.Buffer
	if err := auditsink.WriteCollectorBatchWithReadable(&body, sent, readable); err != nil {
		return fmt.Errorf("server: encode audit feed batch: %w", err)
	}
	payload := body.Bytes()
	defer secret.Wipe(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, batch.EndpointURL, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("server: build audit feed request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if batch.Provider == auditsink.ProviderElastic {
		req.Header.Set("Content-Type", "application/x-ndjson")
	}
	req.Header.Set("X-Trstctl-Idempotency-Key", message.IdempotencyKey)
	req.Header.Set("Idempotency-Key", message.IdempotencyKey)
	if err := authorizeAuditFeedRequest(req, batch.Provider, batch.AuthScheme, batch.BatchID, tokenBytes); err != nil {
		return err
	}
	response, err := client.Do(req) // #nosec G704 -- the tenant's saved audit feed, through the egress-guarded client (CWE-918)
	if err != nil {
		return fmt.Errorf("server: audit feed collector request failed: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode > 299 {
		// Do not copy collector response bodies into the durable outbox error:
		// upstreams routinely echo tokens, request fragments, or tenant data.
		return fmt.Errorf("server: audit feed collector returned HTTP status %d", response.StatusCode)
	}
	if batch.Provider == auditsink.ProviderElastic {
		// A bulk request answers 200 even when items failed; every item must
		// be created or already present (a redelivery) before the batch counts.
		raw, err := io.ReadAll(io.LimitReader(response.Body, 8<<20))
		if err != nil {
			return fmt.Errorf("server: audit feed collector request failed: %w", err)
		}
		failed, status, err := auditsink.ElasticBulkResult(raw)
		secret.Wipe(raw)
		if err != nil {
			return fmt.Errorf("server: audit feed collector returned an unreadable bulk response")
		}
		if failed > 0 {
			return fmt.Errorf("server: audit feed collector refused %d bulk items (first HTTP status %d)", failed, status)
		}
	}
	requestID := boundedCollectorRequestID(
		response.Header.Get("X-Collector-Request-ID"),
		response.Header.Get("X-Splunk-Request-Channel"),
		response.Header.Get("x-ms-request-id"),
	)
	if err := d.orch.RecordAuditFeedDelivered(ctx, message.TenantID, batch, message.IdempotencyKey, requestID); err != nil {
		return fmt.Errorf("server: record audit feed delivery receipt: %w", err)
	}
	return nil
}

// auditFeedAsSent is the queued batch as the receiver gets it: the same records, each with the
// hash it has in the whole log, chained to the batch delivered before. The queued command
// keeps its own commitment, which also a replica of an earlier release can check.
func (d *issuanceDispatcher) auditFeedAsSent(ctx context.Context, tenantID string, batch auditsink.FeedBatch) (auditsink.FeedBatch, error) {
	after := batch.StartSequence - 1
	if d.store != nil {
		feed, found, err := d.store.GetAuditFeed(ctx, tenantID, batch.DestinationID)
		if err != nil {
			return batch, err
		}
		if found && feed.LastDeliveredSequence < batch.StartSequence {
			after = feed.LastDeliveredSequence
		}
	}
	all, head, err := d.audit.CollectorChain(ctx, tenantID, after, batch.EndSequence)
	if err != nil {
		return batch, fmt.Errorf("server: collector source unavailable: %w", err)
	}
	sent := batch
	sent.After, sent.PrevHash, sent.Records = after, head, nil
	queued := batch.Records
	for _, record := range all {
		if len(queued) > 0 && queued[0].Sequence == record.Sequence && queued[0].ID == record.ID {
			sent.Records = append(sent.Records, queued[0])
			sent.Records[len(sent.Records)-1].Hash = record.Hash
			queued = queued[1:]
		} else {
			sent.Omitted = auditsink.AppendSequence(sent.Omitted, record.Sequence)
		}
		sent.ChainHead = record.Hash
	}
	if len(queued) > 0 {
		return batch, fmt.Errorf("server: collector source unavailable: a queued record is not in the log")
	}
	return sent, nil
}

func (d *issuanceDispatcher) auditFeedSuperseded(ctx context.Context, tenantID string, batch auditsink.FeedBatch) (bool, error) {
	if d.store == nil {
		return false, nil
	}
	feed, found, err := d.store.GetAuditFeed(ctx, tenantID, batch.DestinationID)
	if err != nil || !found {
		return false, err
	}
	return feed.LastBatchID != batch.BatchID || feed.LastErrorCode == auditsink.FailureSuperseded, nil
}

func (d *issuanceDispatcher) failAuditFeedBatchTerminal(ctx context.Context, message orchestrator.Message, cause error) error {
	if d.orch == nil {
		return fmt.Errorf("server: audit feed orchestrator is unavailable")
	}
	var batch auditsink.FeedBatch
	if err := json.Unmarshal(message.Payload, &batch); err != nil {
		return fmt.Errorf("server: decode terminal audit feed batch: %w", err)
	}
	return d.orch.RecordAuditFeedFailed(
		ctx, message.TenantID, batch, message.IdempotencyKey, auditsink.FailureReason(cause),
	)
}

func boundedCollectorRequestID(values ...string) string {
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		var out strings.Builder
		for _, r := range value {
			if out.Len() >= 128 {
				break
			}
			if unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("-_.:/", r) {
				out.WriteRune(r)
			}
		}
		return out.String()
	}
	return ""
}
