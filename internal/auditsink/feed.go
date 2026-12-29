// SPDX-License-Identifier: BUSL-1.1

package auditsink

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/auditchain"
)

const (
	ProviderSplunkHEC = "splunk-hec"
	ProviderSentinel  = "sentinel"
)

// FeedBatch is the exact immutable work unit stored in the outbox. Credentials
// remain references; Records are already tenant-filtered and privacy-redacted by
// the audit read service. Retrying this payload cannot silently pick up a newer
// history generation.
type FeedBatch struct {
	BatchID       string `json:"batch_id"`
	DestinationID string `json:"destination_id"`
	Provider      string `json:"provider"`
	EndpointURL   string `json:"endpoint_url"`
	TokenRef      string `json:"token_ref"`
	// AuthScheme is how an Elasticsearch feed presents its credential
	// (P5-L4): empty for an API key, basic or bearer.
	AuthScheme string `json:"auth_scheme,omitempty"`
	// ClientCertRef names the certificate and key a syslog feed presents for
	// RFC 5425 mutual TLS (P5-L2).
	ClientCertRef        string              `json:"client_cert_ref,omitempty"`
	AllowPrivateEndpoint bool                `json:"allow_private_endpoint,omitempty"`
	PrivateEgressCIDRs   []string            `json:"private_egress_cidrs,omitempty"`
	StartSequence        uint64              `json:"start_sequence"`
	EndSequence          uint64              `json:"end_sequence"`
	PrevHash             string              `json:"prev_hash,omitempty"`
	ChainHead            string              `json:"chain_head"`
	Records              []auditchain.Record `json:"records"`
	// After and Omitted are filled in at delivery, never stored: the position the delivery
	// continues from, and the feed's own records that it leaves out after it.
	After   uint64          `json:"-"`
	Omitted []SequenceRange `json:"-"`
}

// SequenceRange is a run of consecutive record numbers of one organization's log.
type SequenceRange struct {
	From uint64 `json:"from"`
	To   uint64 `json:"to"`
}

// AppendSequence adds the next number to ranges given in order.
func AppendSequence(ranges []SequenceRange, sequence uint64) []SequenceRange {
	if n := len(ranges); n > 0 && ranges[n-1].To+1 == sequence {
		ranges[n-1].To = sequence
		return ranges
	}
	return append(ranges, SequenceRange{From: sequence, To: sequence})
}

// NormalizeProvider keeps the API, event schema, dispatcher, and console on one
// closed vocabulary.
func NormalizeProvider(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "splunk", "splunk-hec", "hec":
		return ProviderSplunkHEC, true
	case "sentinel", "azure-sentinel", "azure-monitor":
		return ProviderSentinel, true
	case "syslog", "syslog-tls", "rfc5424":
		return ProviderSyslog, true
	case "elastic", "elasticsearch", "elastic-bulk":
		return ProviderElastic, true
	default:
		return "", false
	}
}

type collectorRecord struct {
	Sequence        uint64             `json:"sequence,omitempty"`
	ID              string             `json:"id"`
	Type            string             `json:"type"`
	TenantID        string             `json:"tenant_id,omitempty"`
	Time            string             `json:"time"`
	ActorSubject    string             `json:"actor_subject,omitempty"`
	ActorRoles      []string           `json:"actor_roles,omitempty"`
	ChainHash       string             `json:"chain_hash,omitempty"`
	Data            json.RawMessage    `json:"data,omitempty"`
	SignedRecord    *auditchain.Record `json:"signed_record,omitempty"`
	HashScope       string             `json:"hash_scope,omitempty"`
	SensitiveErased bool               `json:"sensitive_erased,omitempty"`
}

type splunkCollectorEvent struct {
	Time       float64           `json:"time"`
	Source     string            `json:"source"`
	SourceType string            `json:"sourcetype"`
	Fields     map[string]string `json:"fields,omitempty"`
	Event      collectorRecord   `json:"event"`
}

type sentinelCollectorRecord struct {
	TimeGenerated   string             `json:"TimeGenerated"`
	BatchID         string             `json:"BatchId"`
	Sequence        uint64             `json:"Sequence,omitempty"`
	RecordID        string             `json:"RecordId"`
	EventType       string             `json:"EventType"`
	TenantID        string             `json:"TenantId,omitempty"`
	ActorSubject    string             `json:"ActorSubject,omitempty"`
	ActorRoles      string             `json:"ActorRoles,omitempty"`
	ChainHash       string             `json:"ChainHash,omitempty"`
	Data            json.RawMessage    `json:"Data,omitempty"`
	SignedRecord    *auditchain.Record `json:"SignedRecord,omitempty"`
	HashScope       string             `json:"HashScope,omitempty"`
	SensitiveErased bool               `json:"SensitiveErased,omitempty"`
}

type collectorProof struct {
	Kind      string `json:"trstctl_record"`
	BatchID   string `json:"batch_id"`
	PrevHash  string `json:"prev_hash"`
	ChainHead string `json:"chain_head"`
	Count     int    `json:"count"`
	// The batch covers the log after AfterSequence up to EndSequence. PrevHash is the hash of
	// the record at AfterSequence, so it is the chain head of the batch before. Omitted are
	// the feed's own records in that stretch, which are not sent.
	AfterSequence uint64          `json:"after_sequence"`
	EndSequence   uint64          `json:"end_sequence"`
	Omitted       []SequenceRange `json:"omitted,omitempty"`
}

func collectorRecordFromAudit(record auditchain.Record) collectorRecord {
	out := collectorRecord{
		Sequence: record.Sequence, ID: record.ID, Type: record.Type, TenantID: record.TenantID,
		Time: record.Time.UTC().Format(time.RFC3339Nano), ChainHash: record.Hash, Data: record.Data,
	}
	if record.Actor != nil {
		out.ActorSubject = record.Actor.Subject
		out.ActorRoles = append([]string(nil), record.Actor.Roles...)
	}
	return out
}

// WriteCollectorBatch maps the immutable internal audit shape to each native
// receiver contract. This package intentionally depends only on auditchain: the
// general audit service imports auditsink for writes, so importing the export
// package here would make the event spine circular.
func WriteCollectorBatch(w io.Writer, batch FeedBatch) error {
	return WriteCollectorBatchWithReadable(w, batch, nil)
}

func writeCollectorBatch(w io.Writer, batch FeedBatch, views map[collectorRecordKey]ReadableEvent) error {
	provider, ok := NormalizeProvider(batch.Provider)
	if !ok || provider != batch.Provider {
		return fmt.Errorf("auditsink: unsupported audit-feed provider %q", batch.Provider)
	}
	proof, err := json.Marshal(collectorProof{
		Kind: "chain_trailer", BatchID: batch.BatchID, PrevHash: batch.PrevHash,
		ChainHead: batch.ChainHead, Count: len(batch.Records),
		AfterSequence: batch.After, EndSequence: batch.EndSequence, Omitted: batch.Omitted,
	})
	if err != nil {
		return err
	}
	when := time.Unix(0, 0).UTC()
	if len(batch.Records) > 0 {
		when = batch.Records[len(batch.Records)-1].Time.UTC()
	}
	trailer := collectorRecord{
		ID: "audit-feed-trailer:" + batch.BatchID, Type: "trstctl.audit.chain_trailer",
		Time: when.Format(time.RFC3339Nano), Data: proof,
	}
	switch provider {
	case ProviderSplunkHEC:
		enc := json.NewEncoder(w)
		fields := map[string]string{"trstctl_batch_id": batch.BatchID}
		for _, record := range batch.Records {
			if err := enc.Encode(splunkCollectorEvent{
				Time:   float64(record.Time.UTC().UnixNano()) / float64(time.Second),
				Source: "trstctl", SourceType: "trstctl:audit", Fields: fields,
				Event: collectorRecordWithReadable(record, views),
			}); err != nil {
				return err
			}
		}
		return enc.Encode(splunkCollectorEvent{
			Time:   float64(when.UnixNano()) / float64(time.Second),
			Source: "trstctl", SourceType: "trstctl:audit", Fields: fields, Event: trailer,
		})
	case ProviderSentinel:
		rows := make([]sentinelCollectorRecord, 0, len(batch.Records)+1)
		for _, record := range batch.Records {
			mapped := collectorRecordWithReadable(record, views)
			scope := ""
			if mapped.SignedRecord != nil {
				scope = "SignedRecord"
			}
			rows = append(rows, sentinelCollectorRecord{
				TimeGenerated: record.Time.UTC().Format(time.RFC3339Nano), BatchID: batch.BatchID, Sequence: record.Sequence,
				RecordID: record.ID, EventType: record.Type, TenantID: record.TenantID,
				ActorSubject: mapped.ActorSubject, ActorRoles: strings.Join(mapped.ActorRoles, " "), ChainHash: record.Hash, Data: mapped.Data,
				SignedRecord: mapped.SignedRecord, HashScope: scope, SensitiveErased: mapped.SensitiveErased,
			})
		}
		rows = append(rows, sentinelCollectorRecord{
			TimeGenerated: when.Format(time.RFC3339Nano), BatchID: batch.BatchID, RecordID: trailer.ID,
			EventType: trailer.Type, Data: proof,
		})
		return json.NewEncoder(w).Encode(rows)
	case ProviderSyslog, ProviderElastic:
		records := make([]collectorRecord, 0, len(batch.Records)+1)
		times := make([]time.Time, 0, len(batch.Records)+1)
		for _, record := range batch.Records {
			records = append(records, collectorRecordWithReadable(record, views))
			times = append(times, record.Time)
		}
		records, times = append(records, trailer), append(times, when)
		if provider == ProviderSyslog {
			return writeSyslogBatch(w, records, times)
		}
		return writeElasticBatch(w, batch.BatchID, records, times)
	default:
		return fmt.Errorf("auditsink: unsupported audit-feed provider %q", batch.Provider)
	}
}
