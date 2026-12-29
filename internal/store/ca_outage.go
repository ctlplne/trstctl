// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/discovery/k8stls"
)

// CAUnreachablePrefix starts the note of an order whose CA gave no answer at all.
const CAUnreachablePrefix = "No connection to the CA. "

// An answer of the CA that says nothing against the certificate that was asked for: its
// sign-in was refused, it is too busy, or it is failing.
var caOutageStatus = regexp.MustCompile(`the CA answered HTTP (401|403|429|5\d\d)\b`)

// The longest wait between two tries of a failed renewal. A repair that leaves this much
// of the certificate's life still gets a try.
const longestRenewalWait = 6 * time.Hour

// notSignedPhrase reports whether what the host said only means that the control plane
// gave it no certificate. The host is not the cause then.
func notSignedPhrase(said string) bool {
	return strings.HasPrefix(said, strings.TrimSuffix(k8stls.SigningResultUnavailable, ".")) ||
		said == "the control plane did not sign this host's request"
}

// caOutage is why the order behind a host job has no certificate, when that is the CA's
// side: no connection, refused credentials, too many requests or a failing CA.
type caOutage struct {
	authority, problem string
	// held: this order asks the CA no more; the next renewal makes a new one.
	held bool
}

// caOutageTx reads the outage of the order with operationKey at authority, if the note of
// that order says it was one.
func caOutageTx(ctx context.Context, tx pgx.Tx, tenantID, authority, operationKey string) (*caOutage, error) {
	base, _, _ := strings.Cut(operationKey, ":again-")
	var note string
	err := tx.QueryRow(ctx, `SELECT detail FROM external_ca_order_notes
		WHERE tenant_id = $1 AND operation_key = $2 AND kind = $3`, tenantID, base, ExternalCAAnswer).Scan(&note)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(note, CAUnreachablePrefix) && !caOutageStatus.MatchString(note) {
		return nil, nil
	}
	return &caOutage{authority: authority, problem: note}, nil
}

// sentenceTx says what a person needs to know about an outage during the host job jobID:
// which CA, what went wrong, that the host is fine, how long the old certificate lasts,
// when the next try is and until when a repair is in time.
func (o caOutage) sentenceTx(ctx context.Context, tx pgx.Tx, tenantID string, jobID int64, now time.Time) (string, error) {
	timeline, err := renewalTimelineTx(ctx, tx, tenantID, jobID, "A repair of the CA", o.held, now)
	if err != nil {
		return "", err
	}
	return "The certificate authority " + o.authority + " did not issue the certificate. " +
		capitalized(strings.TrimRight(o.problem, ". ")) + ". The host is fine and needs no repair." + timeline +
		" To test the connection, use Test connection or trstctl-cli external-cas check " + o.authority + ".", nil
}

// renewalTimelineTx says how long the certificate that the host job replaces lasts, when
// the job is tried again and until when the repair is in time. held says that this job's
// order reaches the CA no more.
func renewalTimelineTx(ctx context.Context, tx pgx.Tx, tenantID string, jobID int64, repair string, held bool, now time.Time) (string, error) {
	var status string
	var next, notBefore, notAfter *time.Time
	var payload []byte
	// The job asks again soon; the order to the CA may wait longer, and then that is the
	// next attempt that reaches the CA.
	err := tx.QueryRow(ctx, `SELECT j.status, GREATEST(j.agent_next_attempt_at, (
			SELECT o.next_attempt_at FROM outbox o
			 WHERE o.tenant_id = $1 AND o.destination = 'external-ca.issue' AND o.status = 'pending'
			   AND split_part(o.idempotency_key, ':', 1) = 'agentcsr'
			   AND (split_part(o.idempotency_key, ':', 2) = $3
			     OR (split_part(o.idempotency_key, ':', 2) = 'v2' AND split_part(o.idempotency_key, ':', 3) = $4::text))
			 ORDER BY o.id DESC LIMIT 1)), j.payload FROM outbox j WHERE j.tenant_id = $1 AND j.id = $2`,
		tenantID, jobID, strconv.FormatInt(jobID, 10), agentCSRRefArg(tenantID, jobID)).Scan(&status, &next, &payload)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	var intent struct {
		PredecessorCertificateID string `json:"predecessor_certificate_id"`
	}
	if json.Unmarshal(payload, &intent) == nil && uuid.Validate(intent.PredecessorCertificateID) == nil {
		err = tx.QueryRow(ctx, `SELECT not_before, not_after FROM certificates WHERE tenant_id = $1 AND id = $2::uuid`,
			tenantID, intent.PredecessorCertificateID).Scan(&notBefore, &notAfter)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return "", err
		}
	}
	var text string
	switch {
	case notAfter == nil:
		text += " Nothing is installed there yet."
	case !notAfter.After(now):
		text += " The certificate installed there ended at " + outageTime(*notAfter) + ": repair this now."
	default:
		text += " The certificate installed there stays in service until " + outageTime(*notAfter) + "."
	}
	switch {
	case held && (status == "pending" || status == "processing"):
		text += " This request is not repeated; the renewal starts again by itself, and Retry renewal starts it now."
	case status == "pending" && next != nil && next.After(now):
		text += " The next attempt is at " + outageTime(*next) + "."
	case status == "pending" || status == "processing":
		text += " The next attempt is due now."
	case notAfter == nil:
		text += " This job has ended."
	default:
		text += " This job has ended; trstctl starts another renewal by itself."
	}
	if notAfter != nil && notAfter.After(now) {
		margin := longestRenewalWait
		if notBefore != nil {
			margin = min(margin, notAfter.Sub(*notBefore)/20)
		}
		if by := notAfter.Add(-margin); by.After(now) {
			text += " " + repair + " before " + outageTime(by) + " is in time."
		} else {
			text += " Repair this now: there is little time left."
		}
	}
	return text, nil
}

// capitalized starts the CA's account, which may begin with "the", as a sentence.
func capitalized(text string) string {
	if rest, ok := strings.CutPrefix(text, "the "); ok {
		return "The " + rest
	}
	return text
}

func outageTime(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 UTC") }
