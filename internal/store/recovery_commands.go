// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/tenancy"
)

// Recovery finishes commands that were stored before their event was applied. One
// command that can never be finished must not keep the commands after it, or the
// commands of other tenants, from being finished.

// ErrStoredCommandContradiction marks a retained command that no longer agrees
// with its own record. Trying it again changes nothing.
var ErrStoredCommandContradiction = errors.New("store: retained command contradicts its record")

type contradiction struct{ err error }

func (c contradiction) Error() string   { return c.err.Error() }
func (c contradiction) Unwrap() []error { return []error{c.err, ErrStoredCommandContradiction} }

// Contradiction marks err as a contradiction and keeps its text.
func Contradiction(err error) error {
	if err == nil {
		return nil
	}
	return contradiction{err: err}
}

// commandRefusals are the answers that concern one stored command and nothing else.
var commandRefusals = []error{
	ErrStoredCommandContradiction, ErrIdempotencyConflict,
	ErrApprovalDrifted, ErrApprovalRequestNotFound, ErrApprovalDigestMismatch, ErrApprovalExpired,
	ErrApprovalSuperseded, ErrApprovalConsumed, ErrApprovalNotReady,
	ErrApplicationSecretTenantEpochMismatch,
	events.ErrEventPayloadTooLarge, events.ErrEventWireTooLarge,
}

// recoveryCommandReason says in words that carry no stored value why one command
// cannot be finished now. It is empty for a fault of the database, the event log
// or the signer, which concerns every command.
func recoveryCommandReason(err error) string {
	var syntax *json.SyntaxError
	var mismatch *json.UnmarshalTypeError
	var clock *time.ParseError
	var database *pgconn.PgError
	switch {
	case errors.Is(err, ErrPrivacySubjectErasurePreparationActive):
		return "an erasure of personal data is being prepared for this tenant"
	case errors.Is(err, tenancy.ErrServiceUnavailable):
		return "the tenant is not in service"
	case errors.As(err, &syntax), errors.As(err, &mismatch), errors.As(err, &clock):
		return "the stored command does not decode"
	case errors.As(err, &database):
		// Classes 22 and 23 are about the data of this one statement.
		if strings.HasPrefix(database.Code, "22") || strings.HasPrefix(database.Code, "23") {
			return "the database refuses the record (SQLSTATE " + database.Code + ")"
		}
		return ""
	}
	for _, refusal := range commandRefusals {
		if errors.Is(err, refusal) {
			return err.Error()
		}
	}
	return ""
}

// WaitingCommand is one retained command that a recovery pass left as it was.
type WaitingCommand struct {
	TenantID, Command, Reason string
	err                       error
}

// WaitingCommandsError reports the commands that wait after every other command
// was tried. What each protects stays denied or reserved.
type WaitingCommandsError struct{ Commands []WaitingCommand }

func (e *WaitingCommandsError) Error() string {
	return fmt.Sprintf("store: %d retained command(s) wait: %s", len(e.Commands), e.Commands[0].Reason)
}

func (e *WaitingCommandsError) Unwrap() []error {
	out := make([]error, len(e.Commands))
	for i := range e.Commands {
		out[i] = e.Commands[i].err
	}
	return out
}

// RecoveryPass collects the commands that wait while a recovery step goes on.
type RecoveryPass struct{ waiting []WaitingCommand }

// Keep records err against one command and returns nil, so the next one is tried.
// A fault that concerns every command comes back.
func (p *RecoveryPass) Keep(tenantID, command string, err error) error {
	if err == nil {
		return nil
	}
	reason := recoveryCommandReason(err)
	if reason == "" {
		return err
	}
	p.waiting = append(p.waiting, WaitingCommand{TenantID: tenantID, Command: command, Reason: reason, err: err})
	return nil
}

// Absorb takes over the commands that a list could not read, returning how many.
func (p *RecoveryPass) Absorb(err error) (int, error) {
	var waiting *WaitingCommandsError
	if errors.As(err, &waiting) {
		p.waiting = append(p.waiting, waiting.Commands...)
		return len(waiting.Commands), nil
	}
	return 0, err
}

// Commands names the waiting commands of one tenant.
func (p *RecoveryPass) Commands(tenantID string) []string {
	var out []string
	for _, waiting := range p.waiting {
		if waiting.TenantID == tenantID {
			out = append(out, waiting.Command)
		}
	}
	return out
}

// Err is nil when no command waits.
func (p *RecoveryPass) Err() error {
	if len(p.waiting) == 0 {
		return nil
	}
	return &WaitingCommandsError{Commands: slices.Clone(p.waiting)}
}

// scanCommands reads every row. A row that cannot be read as a command is
// reported beside the rows that can.
func scanCommands[T any](rows pgx.Rows, scan func(pgx.Row) (T, error), identify func(T) (tenantID, command string)) ([]T, error) {
	var out []T
	var pass RecoveryPass
	for rows.Next() {
		command, err := scan(rows)
		if err != nil {
			tenantID, id := identify(command)
			if err := pass.Keep(tenantID, id, err); err != nil {
				return nil, err
			}
			continue
		}
		out = append(out, command)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, pass.Err()
}

// exceptCommands is the non-null array that a list excludes.
func exceptCommands(except []string) []string {
	return append(make([]string, 0, len(except)), except...)
}
