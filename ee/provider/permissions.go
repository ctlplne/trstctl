// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
)

// PermissionClass names a kind of provider action the customer tenant can allow
// or refuse. The empty class is an action the customer's permissions do not
// govern: initial provisioning of a tenant that does not exist yet, and
// break-glass, which keeps its own consent rule.
type PermissionClass string

const (
	ClassNone      PermissionClass = ""
	ClassRead      PermissionClass = "read"
	ClassConfigure PermissionClass = "configure"
	ClassBrand     PermissionClass = "brand"
	ClassExport    PermissionClass = "export"
	ClassEnroll    PermissionClass = "enroll"
	ClassSuspend   PermissionClass = "suspend"
	ClassOffboard  PermissionClass = "offboard"
	// ClassRelease is listing a customer's uncertain deliveries and requesting
	// their release, which lets the customer be suspended, erased or restored.
	ClassRelease PermissionClass = "release"
)

const (
	// AuditProviderActionRefused is recorded in the CUSTOMER's history when its
	// own provider permissions stop a provider action.
	AuditProviderActionRefused = "provider.action_refused"
	// AuditProviderTenantRead is recorded in the customer's history when a
	// provider operator reads its tenant snapshot.
	AuditProviderTenantRead = "provider.tenant_read"

	permissionModeRefuse = "refuse"
	// providerReadEventEvery bounds the customer-visible read record to one per
	// operator and tenant in this window.
	providerReadEventEvery = 5 * time.Minute
	// providerReadLimiterMax bounds the limiter's memory.
	providerReadLimiterMax = 1024
)

// TenantPermissionReader reads what the customer tenant lets a provider do: a
// mode (allow or refuse) for each class, already resolved with the tenant's
// defaults. The core store implements it under the customer's RLS. Nil means no
// customer permissions are consulted.
type TenantPermissionReader interface {
	TenantProviderPermissions(ctx context.Context, tenantID string) (map[string]string, error)
}

// readEventLimiter remembers when each operator+tenant read was last recorded.
type readEventLimiter struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// allow reports whether a read record is due for key, and notes it if so.
func (l *readEventLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if last, ok := l.seen[key]; ok && now.Sub(last) < providerReadEventEvery {
		return false
	}
	if l.seen == nil {
		l.seen = map[string]time.Time{}
	}
	if len(l.seen) >= providerReadLimiterMax {
		for k, t := range l.seen {
			if now.Sub(t) >= providerReadEventEvery {
				delete(l.seen, k)
			}
		}
		if len(l.seen) >= providerReadLimiterMax {
			// Everything is fresh: drop the table rather than grow it. The
			// worst outcome is an extra read record, never a missing one.
			l.seen = map[string]time.Time{}
		}
	}
	l.seen[key] = now
	return true
}

// checkCustomerPermission is the customer's half of authorize. It runs after the
// operator has passed the delegation check, so a refusal names the class: the
// operator already knows the customer exists.
func (s *Service) checkCustomerPermission(ctx context.Context, actor Operator, customerID string, class PermissionClass, record bool) error {
	if class == ClassNone || s.tenantPermissions == nil {
		return nil
	}
	modes, err := s.tenantPermissions.TenantProviderPermissions(ctx, customerID)
	if err != nil {
		// Fail closed: an unreadable customer setting is not consent.
		return fmt.Errorf("%w: the customer tenant's provider permissions could not be read, so the %s action is refused", ErrForbidden, class)
	}
	if modes[string(class)] != permissionModeRefuse {
		return nil
	}
	if record {
		s.recordCustomerEvent(ctx, AuditProviderActionRefused, customerID, actor, string(class),
			"class="+string(class)+": refused by the customer tenant's provider permissions", true)
	}
	return fmt.Errorf("%w: the customer tenant's provider permissions refuse %s actions", ErrForbidden, class)
}

// recordCustomerEvent appends a provider event under the CUSTOMER tenant so it
// is in the customer's own history. The key is derived from the operator, the
// class and the request (or, for a call with no mutation key, the minute), so
// a retry lands on the same event instead of a second one. It reports whether
// the append succeeded.
func (s *Service) recordCustomerEvent(ctx context.Context, typ, customerID string, actor Operator, class, reason string, bucketMinute bool) bool {
	now := s.clock().UTC()
	at := now
	key := mutationKeyFromContext(ctx)
	if key == "" || bucketMinute {
		at = now.Truncate(time.Minute)
		if key == "" {
			key = at.Format(time.RFC3339)
		}
	}
	audit := AuditEvent{Type: typ, TenantID: customerID, OperatorID: actor.ID, OperatorEmail: actor.Email,
		Reason: reason, At: at}
	if s.mutations == nil {
		return s.record(ctx, audit) == nil
	}
	eventKey := strings.Join([]string{typ, actor.ID, class, key}, "\x00")
	_, err := s.mutations.Append(ctx, eventKey, typ, customerID, AuthorityEvent{Audit: audit, EffectiveAt: at})
	return err == nil
}

// noteTenantRead records, at most once per operator and tenant per five
// minutes, that a provider operator read the customer's tenant.
func (s *Service) noteTenantRead(ctx context.Context, actor Operator, customerID, action string) error {
	now := s.clock()
	if !s.readEvents.allow(actor.ID+"\x00"+customerID, now) {
		return nil
	}
	if !s.recordCustomerEvent(ctx, AuditProviderTenantRead, customerID, actor, "read", "action="+action, false) {
		return fmt.Errorf("%w: the read could not be recorded in the customer tenant's history", ErrForbidden)
	}
	return nil
}
