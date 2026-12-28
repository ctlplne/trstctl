// SPDX-License-Identifier: BUSL-1.1

package tenantnames

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Recorded is a second source of names beside the deployment's settings file: names that are
// recorded while the product runs. Every replica reads it at each question, so a change holds at
// once and needs no restart. A build without a source knows the settings file only.
type Recorded interface {
	// DNSNames returns the names a tenant holds and those taken away from it.
	DNSNames(ctx context.Context, tenantID string) (held, withdrawn []string, err error)
	// AnyDNSName reports whether any tenant holds or held a name.
	AnyDNSName(ctx context.Context) (bool, error)
}

// Request is one name that a tenant asked for.
type Request struct {
	Name string    `json:"name"`
	At   time.Time `json:"at"`
}

// Source is a Recorded that the tenant itself can see and ask for more names.
type Source interface {
	Recorded
	// Requests returns the names waiting for an answer, and whether the tenant has somebody
	// to ask.
	Requests(ctx context.Context, tenantID string) (waiting []Request, canAsk bool, err error)
	// Ask records that the tenant wants name, which is already in its stored form.
	Ask(ctx context.Context, tenantID, name, by, idempotencyKey string) error
}

var (
	// ErrTaken is a name that is, covers or lies below a name of another tenant.
	ErrTaken = errors.New("this name, or a part of it, already belongs to another organization on this installation")
	// ErrNothingToAsk is a tenant that no provider keeps.
	ErrNothingToAsk = errors.New("no provider keeps this organization, so there is nobody to ask; the deployment operator assigns names in the settings file")
	// ErrUnproven is a name whose control nobody has shown.
	ErrUnproven = errors.New("it is not shown that your organization controls this domain")
	// ErrHeld is a name that the tenant already has.
	ErrHeld = errors.New("your organization already has this name")
	// ErrTooManyRequests is a tenant with as many waiting requests as it may have.
	ErrTooManyRequests = errors.New("too many requests are waiting; ask your provider to answer them first")
)

// Book is the one place that says which DNS names the platform CA may certify for a tenant.
// Every check asks it, so the settings file and the recorded names cannot disagree.
type Book struct {
	File    Grants
	Records Recorded
}

// Names is what the Book knows about one tenant.
type Names struct {
	File      []string
	Recorded  []string
	Withdrawn []string
	// Shared reports whether names are assigned to any tenant, which limits the platform CA to
	// assigned names even while there is only one tenant.
	Shared bool
	// others are the settings file's names of other tenants. No recorded name reaches them.
	others []string
}

// For reads the tenant's names. An error means nothing is known, and the caller refuses.
func (b Book) For(ctx context.Context, tenantID string) (Names, error) {
	out := Names{File: slices.Clone(b.File[tenantID]), Shared: len(b.File) != 0}
	for other, suffixes := range b.File {
		if other != tenantID {
			out.others = append(out.others, suffixes...)
		}
	}
	if b.Records == nil {
		return out, nil
	}
	held, withdrawn, err := b.Records.DNSNames(ctx, tenantID)
	if err != nil {
		return Names{}, unreadable(err)
	}
	out.Recorded, out.Withdrawn = held, withdrawn
	if !out.Shared {
		if out.Shared, err = b.Assigned(ctx); err != nil {
			return Names{}, err
		}
	}
	return out, nil
}

// Assigned reports whether any tenant has names, in the settings file or recorded. From then on
// the platform CA signs only assigned names, also after the last one was taken away.
func (b Book) Assigned(ctx context.Context) (bool, error) {
	if len(b.File) != 0 || b.Records == nil {
		return len(b.File) != 0, nil
	}
	any, err := b.Records.AnyDNSName(ctx)
	if err != nil {
		return false, unreadable(err)
	}
	return any, nil
}

func unreadable(err error) error {
	return fmt.Errorf("the DNS names of the organization could not be read, so nothing is certified: %w", err)
}

// Assigned reports whether the tenant holds any name.
func (n Names) Assigned() bool { return len(n.File)+len(n.Recorded) != 0 }

// Allows reports whether a certificate of the tenant may carry name. A wildcard counts as the
// domain below it, and a recorded name never reaches a name the settings file gives to
// another tenant.
func (n Names) Allows(name string) bool {
	base, wildcard := strings.CutPrefix(strings.ToLower(name), "*.")
	if !validSuffix(base) {
		return false
	}
	covers := func(suffix string) bool { return within(base, suffix) }
	if slices.ContainsFunc(n.File, covers) {
		return true
	}
	taken := slices.ContainsFunc(n.others, func(other string) bool {
		return within(base, other) || (wildcard && within(other, base))
	})
	return !taken && slices.ContainsFunc(n.Recorded, covers)
}

// TakenAway returns the withdrawn name that covered name, or "" if none did.
func (n Names) TakenAway(name string) string {
	base := strings.TrimPrefix(strings.ToLower(name), "*.")
	for _, suffix := range n.Withdrawn {
		if within(base, suffix) {
			return suffix
		}
	}
	return ""
}

// ErrInvalidName is a text that is no DNS name a tenant can be given.
var ErrInvalidName = errors.New("enter a domain name with at least two labels, such as example.com")

// Normalize returns the stored form of a domain name.
func Normalize(name string) (string, error) {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if !validSuffix(name) {
		return "", ErrInvalidName
	}
	return name, nil
}

// Overlaps reports whether one of the two names is the other or lies below it.
func Overlaps(a, b string) bool { return within(a, b) || within(b, a) }
