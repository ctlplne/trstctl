// SPDX-License-Identifier: BUSL-1.1

// Package cloudsecret inventories metadata from managed secret stores. Content
// inspection is a separate explicit provider option: only then may an adapter
// fetch a value long enough to inspect it through internal/crypto/certinfo and
// wipe it. Both modes return non-secret metadata only. State changes happen
// later through the discovery orchestrator, preserving AN-2.
package cloudsecret

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

const (
	// SourceKind is the served discovery source kind for cloud secret managers.
	SourceKind = "cloud_secret"
	// FindingKindCertificate is the discovery finding kind emitted for certificate
	// material imported from a secret manager.
	FindingKindCertificate = "x509_certificate"
	// FindingKindSecretResource is emitted for metadata-only inventory without
	// retrieving the resource value.
	FindingKindSecretResource = "cloud_secret_resource"
)

// Secret is one secret-manager value under inspection. Value may contain private
// material and must be wiped by the provider after InspectSecret returns.
// Fields, when the provider's value is a field map, carries the same material
// by field (also the provider's to wipe) so a credential finding names its field.
type Secret struct {
	Name       string
	ResourceID string
	Location   string
	Provenance string
	Value      []byte
	Fields     []SecretField
	Metadata   map[string]string
	// GenericHighEntropy adds the opt-in generic high-entropy rule to the
	// credential rules (A172-L4): a value no specific rule names is reported
	// when it is one random-looking token.
	GenericHighEntropy bool
}

// ErrGenericHighEntropyNeedsInspection refuses the generic rule on a
// provider that does not inspect content: the rule reads values (A172-L4).
var ErrGenericHighEntropyNeedsInspection = errors.New("generic_high_entropy needs inspect_content: the generic rule reads values")

// ValidateProviderOptions refuses a source configuration whose provider asks
// for the generic high-entropy rule without content inspection (A172-L4).
func ValidateProviderOptions(raw []byte) error {
	var cfg struct {
		Providers []struct {
			InspectContent     bool `json:"inspect_content"`
			GenericHighEntropy bool `json:"generic_high_entropy"`
		} `json:"providers"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("decode secret store providers: %w", err)
	}
	for i, p := range cfg.Providers {
		if p.GenericHighEntropy && !p.InspectContent {
			return fmt.Errorf("provider %d: %w", i+1, ErrGenericHighEntropyNeedsInspection)
		}
	}
	return nil
}

// Found is one certificate discovered inside a managed cloud secret.
type Found struct {
	Kind       string
	Provider   string
	ResourceID string
	SecretName string
	Location   string
	Provenance string
	Cert       certinfo.Info
	// Credential is set on FindingKindAPIKey findings.
	Credential *Credential
	Metadata   map[string]string
}

// MetadataFound creates a value-free inventory record from a list or metadata
// response. It is safe to call regardless of content-inspection policy.
func MetadataFound(provider, resourceID, name, location, provenance string, metadata map[string]string) Found {
	return Found{
		Kind: FindingKindSecretResource, Provider: provider, ResourceID: nonempty(resourceID, name),
		SecretName: name, Location: location, Provenance: provenance, Metadata: cloneMap(metadata),
	}
}

// InspectSecret extracts certificate findings and credential findings (API
// keys, tokens, private keys; A172) from one secret value. A value holding
// neither returns no findings and no error.
func InspectSecret(provider string, secret Secret) ([]Found, error) {
	// An unparseable certificate block is skipped: one bad value must not drop
	// the secret's other findings or the provider's whole run (N0162).
	infos, _ := certinfo.InspectAllLenient(secret.Value)
	out := make([]Found, 0, len(infos))
	for i, info := range infos {
		meta := cloneMap(secret.Metadata)
		if len(infos) > 1 {
			meta["certificate_index"] = fmt.Sprint(i)
		}
		out = append(out, Found{
			Kind:       FindingKindCertificate,
			Provider:   provider,
			ResourceID: nonempty(secret.ResourceID, secret.Name),
			SecretName: secret.Name,
			Location:   secret.Location,
			Provenance: secret.Provenance,
			Cert:       info,
			Metadata:   meta,
		})
	}
	return append(out, inspectCredentials(provider, secret)...), nil
}

func cloneMap(in map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range in {
		out[k] = v
	}
	return out
}

func nonempty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// Sink receives discovered cloud-secret certificate findings.
type Sink interface {
	Record(ctx context.Context, f Found) error
}

// MemorySink collects discoveries in memory for tests.
type MemorySink struct {
	mu    sync.Mutex
	items []Found
}

// NewMemorySink returns an empty memory sink.
func NewMemorySink() *MemorySink { return &MemorySink{} }

// Record stores one finding.
func (m *MemorySink) Record(_ context.Context, f Found) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items = append(m.items, f)
	return nil
}

// All returns a snapshot of recorded findings.
func (m *MemorySink) All() []Found {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Found, len(m.items))
	copy(out, m.items)
	return out
}

// Provider enumerates certificate-bearing secrets from one cloud service.
type Provider interface {
	Name() string
	Enumerate(ctx context.Context) ([]Found, error)
}

// Report summarizes a cloud secret-manager discovery pass.
type Report struct {
	Providers  int
	Discovered int
	Failed     int // providers that returned an error
	// Outcomes names every provider's terminal result (sorted by provider name)
	// so a partial pass says which provider failed and why.
	Outcomes []ProviderOutcome
}

// ProviderOutcome is one provider's terminal result in a discovery pass.
type ProviderOutcome struct {
	Provider string
	Status   string // OutcomeSucceeded or OutcomeFailed
	Error    string
	Cause    error `json:"-"`
}

// Provider outcome statuses.
const (
	OutcomeSucceeded = "succeeded"
	OutcomeFailed    = "failed"
)

type config struct {
	workers int
	queue   int
	backoff time.Duration
}

// Option configures a Discoverer.
type Option func(*config)

// WithWorkers sets the maximum provider concurrency.
func WithWorkers(n int) Option {
	return func(c *config) {
		if n > 0 {
			c.workers = n
		}
	}
}

// WithQueue sets the bounded provider queue.
func WithQueue(n int) Option {
	return func(c *config) {
		if n >= 0 {
			c.queue = n
		}
	}
}

// WithBackoff sets the retry wait for backpressure.
func WithBackoff(d time.Duration) Option {
	return func(c *config) {
		if d > 0 {
			c.backoff = d
		}
	}
}

// Discoverer enumerates providers on an isolated bounded worker pool.
type Discoverer struct {
	sink    Sink
	pool    *bulkhead.Pool
	backoff time.Duration
}

// NewDiscoverer builds a cloud secret-manager discoverer.
func NewDiscoverer(sink Sink, opts ...Option) *Discoverer {
	cfg := config{workers: 4, queue: 64, backoff: 5 * time.Millisecond}
	for _, o := range opts {
		o(&cfg)
	}
	return &Discoverer{
		sink:    sink,
		pool:    bulkhead.New(bulkhead.Config{Name: "cloud-secret-discovery", Workers: cfg.workers, Queue: cfg.queue}),
		backoff: cfg.backoff,
	}
}

// Close shuts down the worker pool.
func (d *Discoverer) Close() { d.pool.Close() }

// Discover records every finding from every provider. A provider failure is counted
// and does not discard other providers' findings.
func (d *Discoverer) Discover(ctx context.Context, providers []Provider) Report {
	rep := Report{Providers: len(providers), Outcomes: make([]ProviderOutcome, 0, len(providers))}
	var (
		wg sync.WaitGroup
		mu sync.Mutex
	)
	outcome := func(name, status string, cause error) {
		var detail string
		if cause != nil {
			detail = cause.Error()
		}
		if status == OutcomeFailed {
			rep.Failed++
		}
		rep.Outcomes = append(rep.Outcomes, ProviderOutcome{Provider: name, Status: status, Error: detail, Cause: cause})
	}
	for _, p := range providers {
		p := p
		wg.Add(1)
		task := func() {
			defer wg.Done()
			found, err := p.Enumerate(ctx)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				outcome(p.Name(), OutcomeFailed, err)
				return
			}
			for _, f := range found {
				if err := d.sink.Record(ctx, f); err != nil {
					outcome(p.Name(), OutcomeFailed, err)
					return
				}
				rep.Discovered++
			}
			outcome(p.Name(), OutcomeSucceeded, nil)
		}
		if err := d.submit(ctx, task); err != nil {
			wg.Done()
			mu.Lock()
			outcome(p.Name(), OutcomeFailed, err)
			mu.Unlock()
		}
	}
	wg.Wait()
	sort.SliceStable(rep.Outcomes, func(i, j int) bool { return rep.Outcomes[i].Provider < rep.Outcomes[j].Provider })
	return rep
}

func (d *Discoverer) submit(ctx context.Context, task func()) error {
	for {
		err := d.pool.Submit(task)
		if err == nil {
			return nil
		}
		var rj *bulkhead.Rejected
		if !errors.As(err, &rj) || !rj.Retryable() {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(d.backoff):
		}
	}
}
