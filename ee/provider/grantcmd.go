// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	corestore "trstctl.com/trstctl/internal/store"
)

// GrantCommandOptions keeps offline bootstrap aligned with the served identity
// boundary. SCIM-enabled deployments require a provisioned directory identity.
type GrantCommandOptions struct {
	RequireDirectory bool
}

func RunGrantCommand(ctx context.Context, dsn string, natsConfig config.NATS, args []string, stdout, stderr io.Writer, options ...GrantCommandOptions) error {
	fs := flag.NewFlagSet("provider-grant", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		operator   = fs.String("operator", "", "operator reference: signed IdP subject, SCIM userName, or canonical directory id")
		customer   = fs.String("customer", "", "customer the grant is over: the tenant id, or the customer slug you will provision (its id is derived from the slug and printed)")
		operations = fs.String("operations", "", "comma-separated operations: read,provision,suspend,resume,offboard,break-glass")
		grantedBy  = fs.String("granted-by", "", "who issued this grant, recorded for audit")
		revoke     = fs.Bool("revoke", false, "remove the named grants instead of adding them")
		expiresAt  = fs.String("expires-at", "", "optional RFC3339 time after which the grant no longer authorizes anything (grants only)")
		idemKey    = fs.String("idempotency-key", "", "required stable key; identical retry returns the original authority event")
	)
	fs.Usage = func() {
		_, _ = fmt.Fprintf(stderr, "usage: trstctl provider-grant -operator ID -customer TENANT -operations read,suspend\n\n"+
			"Grants a provider operator authority over one customer. There is deliberately no\n"+
			"wildcard customer: a wildcard grant is indistinguishable from the unscoped access\n"+
			"this mechanism replaces.\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*operator) == "" || strings.TrimSpace(*customer) == "" {
		fs.Usage()
		return fmt.Errorf("provider-grant: both -operator and -customer are required; a grant " +
			"naming only one side reads like access somebody has")
	}
	if strings.TrimSpace(*idemKey) == "" {
		fs.Usage()
		return fmt.Errorf("provider-grant: -idempotency-key is required; provider authority mutations may not bypass AN-5")
	}
	ops, err := parseDelegatedOperations(*operations)
	if err != nil {
		return err
	}
	var expiry time.Time
	if strings.TrimSpace(*expiresAt) != "" {
		if *revoke {
			return errors.New("provider-grant: -expires-at applies to a grant, not a revoke")
		}
		parsed, perr := time.Parse(time.RFC3339, strings.TrimSpace(*expiresAt))
		if perr != nil {
			return fmt.Errorf("provider-grant: -expires-at must be RFC3339: %w", perr)
		}
		expiry = parsed
	}
	customerID, derived := ResolveCustomerRef(*customer)

	st, err := corestore.Open(ctx, dsn)
	if err != nil {
		return fmt.Errorf("provider-grant: open database: %w", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		return fmt.Errorf("provider-grant: migrate database: %w", err)
	}
	// This offline command does not own the persistent audit signer required to
	// rewrite history. Its constructor therefore installs the live v1 floor and
	// refuses to replay until the central server has completed AUD-116 sanitation.
	log, err := events.OpenRequiringSanitizedSchedulerHistory(ctx, natsConfig,
		events.WithRequiredPrivacyEventPolicies(),
		events.WithHistoryRewriteCoordinator(corestore.NewHistoryRewriteCoordinator(st)),
		events.WithRequiredAppendAdmission(),
		// The offline command emits only delegation events. It has no tenant
		// custody keys, so it cannot authenticate sealed-bearing events. Keep
		// its narrow producer inside the same key-state, history and restore
		// fences used by the serving event source.
		events.WithAppendAdmission(func(admitCtx context.Context, candidate events.Event,
			publish func(context.Context) (events.Event, error),
		) (events.Event, error) {
			if candidate.Type != EventDelegationGranted && candidate.Type != EventDelegationRevoked {
				return events.Event{}, fmt.Errorf("provider-grant: unexpected event type %q", candidate.Type)
			}
			var published events.Event
			err := st.WithRestoreIngressSession(admitCtx, func(session context.Context) error {
				return st.WithGlobalKeyStateAdmission(session, corestore.KeyStateShared, func(keyState context.Context) error {
					return events.WithIngressHistoryRead(keyState, func(history context.Context) error {
						return st.WithRestoreEventIngress(history, candidate.TenantID, candidate.ID, candidate.Type,
							func(owner context.Context) error {
								var publishErr error
								published, publishErr = publish(owner)
								return publishErr
							})
					})
				})
			})
			return published, err
		}))
	if err != nil {
		return fmt.Errorf("provider-grant: open event log (run this offline when using embedded NATS): %w", err)
	}
	defer func() { _ = log.Close() }()
	runtime := NewAuthorityRuntime(st, log)
	if err := runtime.Bootstrap(ctx); err != nil {
		return fmt.Errorf("provider-grant: bootstrap authority history: %w", err)
	}
	requireDirectory := false
	for _, option := range options {
		requireDirectory = requireDirectory || option.RequireDirectory
	}
	operatorID, err := resolveGrantOperator(ctx, NewPGAccessStore(st), *operator, requireDirectory, *revoke)
	if err != nil {
		return err
	}
	mutations := make([]DelegationMutation, 0, len(ops))
	for _, op := range ops {
		mutations = append(mutations, DelegationMutation{
			OperatorID: operatorID, CustomerID: customerID,
			Operation: op, GrantedBy: strings.TrimSpace(*grantedBy), Source: hostCommandDelegationSource, ExpiresAt: expiry,
		})
	}
	bindingBytes, err := json.Marshal(struct {
		Operator, Customer, Operations, GrantedBy, ExpiresAt string
		Revoke                                               bool
	}{
		Operator: strings.TrimSpace(*operator), Customer: customerID,
		Operations: strings.TrimSpace(*operations), GrantedBy: strings.TrimSpace(*grantedBy),
		ExpiresAt: strings.TrimSpace(*expiresAt), Revoke: *revoke,
	})
	if err != nil {
		return err
	}
	ctx = contextWithMutationBinding(ctx, "sha256:"+crypto.SHA256Hex(bindingBytes))
	typ, verb := EventDelegationGranted, "granted"
	if *revoke {
		typ, verb = EventDelegationRevoked, "revoked"
	}
	now := time.Now().UTC()
	canonical, err := runtime.Mutations.Append(ctx, strings.TrimSpace(*idemKey), typ, customerID,
		AuthorityEvent{Delegations: mutations, EffectiveAt: now,
			Audit: AuditEvent{Type: typ, TenantID: customerID,
				OperatorID: strings.TrimSpace(*grantedBy), Subject: "provider-grant",
				// The -granted-by name is whatever the host user typed; the
				// customer's history says plainly that this came from the host.
				Reason: delegationReason(verb, ops, operatorID, strings.TrimSpace(*grantedBy), expiry, "from the deployment host's command line, outside the provider API"),
				At:     now}})
	if err != nil {
		return fmt.Errorf("provider-grant: %w", err)
	}
	operatorID, err = grantResultOperator(canonical)
	if err != nil {
		return err
	}
	preposition := "to"
	if *revoke {
		preposition = "from"
	}
	if derived {
		_, _ = fmt.Fprintf(stdout, "%s %s on customer %s (id %s, derived from the slug) %s %s\n", verb, *operations, strings.TrimSpace(*customer), customerID, preposition, operatorID)
	} else {
		_, _ = fmt.Fprintf(stdout, "%s %s on %s %s %s\n", verb, *operations, customerID, preposition, operatorID)
	}
	return nil
}

func resolveGrantOperator(ctx context.Context, directory OperatorDirectory, reference string, required, revoke bool) (string, error) {
	reference = strings.TrimSpace(reference)
	identity, err := directory.ResolveOperator(ctx, reference)
	if errors.Is(err, ErrNotFound) && !required {
		return reference, nil
	}
	if errors.Is(err, ErrNotFound) {
		return "", fmt.Errorf("provider-grant: operator %q is not provisioned; provision the Provider SCIM identity before granting access: %w", reference, err)
	}
	if err != nil {
		return "", fmt.Errorf("provider-grant: resolve operator: %w", err)
	}
	if !identity.Active && !revoke {
		return "", fmt.Errorf("provider-grant: an inactive operator cannot receive authority: %w", ErrForbidden)
	}
	if strings.TrimSpace(identity.ID) == "" {
		return "", errors.New("provider-grant: directory returned an empty operator id")
	}
	return identity.ID, nil
}

// A retry prints the operator in the original durable result, even if a mutable
// directory alias has since changed. It never claims a fresh grant was made.
func grantResultOperator(event events.Event) (string, error) {
	var result AuthorityEvent
	if err := json.Unmarshal(event.Data, &result); err != nil {
		return "", fmt.Errorf("provider-grant: decode recorded authority: %w", err)
	}
	delegations := authorityDelegations(result)
	if len(delegations) == 0 || strings.TrimSpace(delegations[0].OperatorID) == "" {
		return "", errors.New("provider-grant: recorded authority has no operator")
	}
	return delegations[0].OperatorID, nil
}

// ResolveCustomerRef turns the operator's -customer value into the customer
// tenant id the provider plane authorizes against. A customer does not exist
// before it is provisioned, and its id is derived deterministically from its
// slug (CustomerID), so a grant may name the slug the operator is about to
// provision; a value that already is a uuid is used as given. The second
// result reports whether the id was derived.
func ResolveCustomerRef(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if _, err := uuid.Parse(value); err == nil {
		return strings.ToLower(value), false
	}
	return CustomerID(value), true
}

// parseDelegatedOperations refuses anything outside the closed vocabulary.
//
// A typo'd operation that were accepted would store a grant that authorizes
// nothing, and the operator would see "granted" and later be refused with no
// way to connect the two.
func parseDelegatedOperations(raw string) ([]Operation, error) {
	fields := strings.Split(raw, ",")
	known := map[Operation]bool{}
	for _, op := range Operations {
		known[op] = true
	}
	var out []Operation
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		op := Operation(f)
		if !known[op] {
			return nil, fmt.Errorf("provider-grant: %q is not a delegable operation; the set is %v",
				f, Operations)
		}
		out = append(out, op)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("provider-grant: -operations is required. A grant with no operations " +
			"authorizes nothing, and storing one would put a row in the table that reads like access")
	}
	return out, nil
}
