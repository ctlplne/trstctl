// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/privacy"
)

// Stored answers and queued messages are long: a bulk command answers with an entry for each
// certificate, and a batch of an audit feed carries hundreds of records. An erasure reads them
// in pages and in work that grows with their length. The command that asks for the erasure
// hands over the name, which is searched wherever it stands. Recovery, a replica and a later
// replay know the reference only; they replace the values that are the person, and a rebuild
// leaves present messages alone.

type erasedSubjectKey struct{}

// WithErasedSubject hands the name of the person to the erasure that the asking command applies.
// Nothing stores it.
func WithErasedSubject(ctx context.Context, subject string) context.Context {
	return context.WithValue(ctx, erasedSubjectKey{}, subject)
}

// longestSubjectBytes is the longest name of a person that the access API takes.
const longestSubjectBytes = 1024

const messagePage = 50

// privacyMessageStatements read a page of a message column in the order of its key, after the
// key $2, and replace one message. The last column says that a machine reads the message: a job
// for an agent, a connector or a certificate authority names hosts and files.
var privacyMessageStatements = map[string]struct{ page, update string }{
	"idempotency_keys.result": {
		page: `SELECT key, result, false FROM idempotency_keys
			WHERE tenant_id = $1 AND result IS NOT NULL AND ($2::text IS NULL OR key > $2) ORDER BY key LIMIT $3`,
		update: `UPDATE idempotency_keys SET result = $3 WHERE tenant_id = $1 AND key = $2`,
	},
	"outbox.payload": {
		page: `SELECT id::text, payload, split_part(destination, '.', 1) IN
			('endpoint', 'connector', 'ca', 'external-ca', 'rollout', 'trust', 'migration', 'incident', 'inspection', 'vdec',
			 'discovery', 'revocation', 'pqc', 'ssh', 'adcs', 'licensed_crypto') FROM outbox
			WHERE tenant_id = $1 AND ($2::text IS NULL OR id > $2::text::bigint) ORDER BY outbox.id LIMIT $3`,
		update: `UPDATE outbox SET payload = $3 WHERE tenant_id = $1 AND id = $2::text::bigint`,
	},
}

type storedMessage struct {
	Key        string
	Body       []byte
	ForMachine bool
}

// eraseMessages rewrites the readable JSON messages of the column that name the person.
func (c privacyPersonColumn) eraseMessages(ctx context.Context, tx pgx.Tx, tenantID, subjectRef, placeholder string) error {
	if inRebuild(ctx) {
		return nil
	}
	name, _ := ctx.Value(erasedSubjectKey{}).(string)
	if name != "" && privacy.SubjectRef(tenantID, name) != subjectRef {
		name = ""
	}
	statements := privacyMessageStatements[c.table+"."+c.column]
	var after *string
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, statements.page, tenantID, after, messagePage)
		if err != nil {
			return err
		}
		page, err := pgx.CollectRows(rows, pgx.RowToStructByPos[storedMessage])
		if err != nil {
			return err
		}
		for _, message := range page {
			if err := ctx.Err(); err != nil {
				return err
			}
			if !json.Valid(message.Body) {
				continue
			}
			next := string(message.Body)
			// The host sam-dev is not the person sam. An email address is nobody's host.
			if !message.ForMachine || strings.Contains(name, "@") {
				next = redactNamedTokens(next, name, placeholder)
			}
			next = redactPersonValues(tenantID, subjectRef, placeholder, next)
			if next == string(message.Body) {
				continue
			}
			if _, err := tx.Exec(ctx, statements.update, tenantID, message.Key, []byte(next)); err != nil {
				return err
			}
		}
		if len(page) < messagePage {
			return nil
		}
		after = &page[len(page)-1].Key
	}
}

// redactNamedTokens replaces name where it is a complete token of a JSON text, as it is or as
// JSON escapes it.
func redactNamedTokens(value, name, placeholder string) string {
	if name == "" {
		return value
	}
	forms := []string{name}
	if written, err := json.Marshal(name); err == nil && string(written[1:len(written)-1]) != name {
		forms = append(forms, string(written[1:len(written)-1]))
	}
	for _, form := range forms {
		if !strings.Contains(value, form) {
			continue
		}
		starts, ends := events.PrivacyTokenBoundaries(value)
		var out strings.Builder
		done, from := 0, 0
		for {
			at := strings.Index(value[from:], form)
			if at < 0 {
				break
			}
			start, end := from+at, from+at+len(form)
			_, startsHere := slices.BinarySearch(starts, start)
			_, endsHere := slices.BinarySearch(ends, end)
			if (startsHere || start == done) && endsHere {
				out.WriteString(value[done:start])
				out.WriteString(placeholder)
				done, from = end, end
				continue
			}
			from = start + 1
		}
		out.WriteString(value[done:])
		value = out.String()
	}
	return value
}

// redactPersonValues replaces every string of a JSON text that is the person as a whole. The
// rest of the text stays byte for byte.
func redactPersonValues(tenantID, subjectRef, placeholder, document string) string {
	var out strings.Builder
	done := 0
	for i := 0; i < len(document); i++ {
		if document[i] != '"' {
			continue
		}
		end, escaped := i+1, false
		for ; end < len(document) && document[end] != '"'; end++ {
			if document[end] == '\\' {
				escaped = true
				end++
			}
		}
		if end >= len(document) {
			break
		}
		value := document[i+1 : end]
		if escaped && json.Unmarshal([]byte(document[i:end+1]), &value) != nil {
			value = ""
		}
		if len(value) <= longestSubjectBytes && subjectValueMatches(tenantID, subjectRef, value) {
			out.WriteString(document[done : i+1])
			out.WriteString(placeholder)
			done = end
		}
		i = end
	}
	if done == 0 {
		return document
	}
	out.WriteString(document[done:])
	return out.String()
}
