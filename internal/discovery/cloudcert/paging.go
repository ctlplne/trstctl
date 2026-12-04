// SPDX-License-Identifier: BUSL-1.1

package cloudcert

import "fmt"

// Paging bounds (N0158): a provider endpoint chooses how many pages and items
// it returns, so an enumeration stops at fixed bounds and at a page token it
// has already seen.
const (
	MaxPages = 1000
	MaxItems = 50000
)

// PageGuard counts the pages and items of one enumeration.
type PageGuard struct {
	pages, items int
	seen         map[string]struct{}
}

// Next records one page that carried n items and names the token that leads to
// the following page ("" for the last); it fails when a bound is passed or a
// token repeats.
func (g *PageGuard) Next(n int, token string) error {
	g.pages++
	g.items += n
	if g.pages > MaxPages {
		return fmt.Errorf("cloudcert: the provider returned more than %d pages", MaxPages)
	}
	if g.items > MaxItems {
		return fmt.Errorf("cloudcert: the provider returned more than %d items", MaxItems)
	}
	if token == "" {
		return nil
	}
	if g.seen == nil {
		g.seen = map[string]struct{}{}
	}
	if _, repeated := g.seen[token]; repeated {
		return fmt.Errorf("cloudcert: the provider repeated a page token")
	}
	g.seen[token] = struct{}{}
	return nil
}
