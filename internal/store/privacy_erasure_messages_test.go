// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/auditchain"
	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/store"
)

// An erasure ends within seconds however long the stored answers and the queued messages of an
// organization are. It searches them once, in work that grows with their length: a bulk answer
// for a thousand sites and two batches of an audit feed here.
func TestAnErasureEndsWithLongStoredAnswersAndFeedBatches(t *testing.T) {
	const person, other = "erin@example.test", "frank@example.test"
	const sentence = "stopped by " + person + " after review"
	s := newStore(t)
	ctx := t.Context()
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "Answers"}); err != nil {
		t.Fatal(err)
	}
	erase := func(ctx context.Context, subject string) time.Duration {
		t.Helper()
		erasure, err := s.SelectPrivacySubjectErasure(ctx, tenantA, subject)
		if err != nil {
			t.Fatal(err)
		}
		bounded, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		begin := time.Now()
		if err := s.WithTenant(bounded, tenantA, func(tx pgx.Tx) error { return s.ApplyPrivacySubjectErasedTx(bounded, tx, erasure) }); err != nil {
			t.Fatalf("after %s: %v", time.Since(begin).Round(time.Millisecond), err)
		}
		return time.Since(begin)
	}
	entries := make([]string, 1000)
	for i := range entries {
		entries[i] = fmt.Sprintf(`{"identity_id":"1d000000-0000-4000-8000-%012d","name":"web-%04d.shop.example.test","status":"revoked","reason":"cessationOfOperation"}`, i, i)
	}
	answer := []byte(`{"requested_by":"` + person + `","detail":"` + sentence + `","seen_by":"` + other + `","results":[` + strings.Join(entries, ",") + `]}`)
	batch := auditsink.FeedBatch{BatchID: "6f0c0000-0000-4000-8000-000000000001", Provider: "splunk-hec", StartSequence: 1, EndSequence: 500}
	for i := range 500 {
		batch.Records = append(batch.Records, auditchain.Record{Sequence: uint64(i + 1), ID: fmt.Sprintf("1d000000-0000-4000-8000-%012d", i), Type: "certificate.recorded", TenantID: tenantA,
			Data: json.RawMessage(fmt.Sprintf(`{"by":"%s","note":"delegate:%s","subject":"CN=web-%04d.shop.example.test","sans":["web-%04d.shop.example.test"],"fingerprint":"%064x"}`, person, person, i, i, i))})
	}
	payload, err := json.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	seed := func() {
		t.Helper()
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			for i := range 3 {
				if _, err := tx.Exec(ctx, `INSERT INTO idempotency_keys (tenant_id, key, status, result, completed_at) VALUES ($1, $2, 'completed', $3, now())
					ON CONFLICT (tenant_id, key) DO UPDATE SET result = EXCLUDED.result`, tenantA, fmt.Sprintf("bulk-%d", i), answer); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(ctx, `DELETE FROM outbox WHERE tenant_id = $1`, tenantA); err != nil {
				return err
			}
			for i, status := range []string{"delivered", "pending"} {
				if _, err := tx.Exec(ctx, `INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, status) VALUES ($1, 'audit.feed', $2, $3, $4)`,
					tenantA, payload, fmt.Sprintf("feed-%d", i), status); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	messages := func() (out [][]byte) {
		t.Helper()
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `SELECT result FROM idempotency_keys WHERE tenant_id = $1 UNION ALL SELECT payload FROM outbox WHERE tenant_id = $1`, tenantA)
			if err != nil {
				return err
			}
			out, err = pgx.CollectRows(rows, pgx.RowTo[[]byte])
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	count := func(text string) (n int) {
		for _, message := range messages() {
			if !json.Valid(message) {
				t.Fatalf("a stored message is no longer JSON: %.200s", message)
			}
			n += bytes.Count(message, []byte(text))
		}
		return n
	}
	baseline := erase(ctx, "nobody@example.test")

	// The command that asks for the erasure knows the name, and finds it wherever it stands.
	seed()
	took := erase(erasureContext(ctx, person), person)
	t.Logf("an erasure takes %s without messages and %s with them", baseline.Round(time.Millisecond), took.Round(time.Millisecond))
	if took > baseline+5*time.Second {
		t.Errorf("the erasure with long messages takes %s", took)
	}
	if left := count(person); left != 0 {
		t.Errorf("%d mentions of the person are left in stored answers and queued messages", left)
	}
	if kept := count(other); kept != 3 {
		t.Errorf("another person is named %d times after the erasure, want 3", kept)
	}

	// Recovery and a replica know the reference only: a value that is the person goes, in work
	// that grows with the length of the message.
	seed()
	if took = erase(ctx, person); took > baseline+5*time.Second {
		t.Errorf("the erasure by reference takes %s", took)
	}
	if left := count(`"` + person + `"`); left != 0 {
		t.Errorf("%d values that are the person are left", left)
	}
	if left := count(sentence); left != 3 {
		t.Errorf("a sentence was searched by reference: %d left, want 3", left)
	}

	// A rebuild of the read model replays old erasures and leaves present messages alone.
	seed()
	before := count(person)
	for range 10 {
		erase(store.WithRebuild(ctx), person)
	}
	if after := count(person); after != before {
		t.Errorf("a rebuild searched present messages: %d mentions before, %d after", before, after)
	}
}

// erasureContext is the context of the command that asks for the erasure of subject.
func erasureContext(ctx context.Context, subject string) context.Context {
	return store.WithErasedSubject(ctx, subject)
}
