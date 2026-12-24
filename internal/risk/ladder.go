// SPDX-License-Identifier: BUSL-1.1

package risk

import (
	"fmt"
	"math"
	"strings"
	"time"
)

// Tier is how urgent a credential's worst problem is. The tiers are ordered the way a
// PKI engineer would defend: a certificate that is expired and still in service comes
// first, then broken cryptography in service, then a certificate that ends soon with
// nobody to renew it, then a distrusted issuer, then a missing owner or a stale rotation.
type Tier int

const (
	TierNone Tier = iota
	TierHygiene
	TierDistrusted
	TierReported
	TierEndingUnowned
	TierBrokenCrypto
	TierExpired
)

// band is the span of contextual scores a tier owns. A credential's place inside it grows
// with how much its other evidence adds, and never reaches the top, so two credentials of
// one tier are told apart and a tier never climbs over the one above it.
type band struct{ floor, width float64 }

var tierBands = map[Tier]band{
	TierExpired:       {92, 7.9},
	TierBrokenCrypto:  {85, 6.9},
	TierEndingUnowned: {75, 9.9},
	TierDistrusted:    {66, 8.9},
	TierReported:      {70, 29.9},
	TierHygiene:       {35, 29},
	TierNone:          {0, 34},
}

// unservedDrop lowers the problems of a certificate that no endpoint serves: a copy in a
// file is a smaller risk than the same certificate answering connections.
const unservedDrop = 30

// Facts are what the ladder reads about a credential beyond its six-factor score.
type Facts struct {
	// Places lists every place the credential was seen, endpoints first. Served lists
	// the endpoints that answer connections with it.
	Places []string
	Served []string
	// OnlyFiles is set for a certificate seen only as a file or a record, with no endpoint
	// serving it.
	OnlyFiles bool
	// Weak and Distrusted carry the verdict of the key and the issuer.
	Weak        bool
	WeakReason  string
	Distrusted  string
	DistrustWhy string
	// Reported is the risk a detector gave a finding that is not a certificate or a key file
	// (a leaked secret, an exposed token, a cloud key). It places the finding from 70 to 99.9.
	Reported int
	// WeakContext counts weak cryptographic assets around the credential in the graph.
	WeakContext int
}

func (f Facts) servedAt() string {
	switch len(f.Served) {
	case 0:
		return ""
	case 1:
		return f.Served[0]
	default:
		return fmt.Sprintf("%s and %d other places", f.Served[0], len(f.Served)-1)
	}
}

// ladderInput is everything the tier decision reads.
type ladderInput struct {
	now         time.Time
	expiresAt   time.Time
	ownerActive bool
	facts       Facts
	weakContext int
	blast       int
	privileged  bool
	staleRotate bool
}

// ladderResult is a credential's tier, its score and the sentence that says why.
type ladderResult struct {
	tier   Tier
	score  float64
	reason string
}

func classify(in ladderInput) ladderResult {
	tier, reason, x := TierNone, "No expiry, key, issuer or owner problem found.", 0.0
	untilExpiry := in.expiresAt.Sub(in.now)
	hasExpiry := !in.expiresAt.IsZero()
	weak := in.facts.Weak || in.weakContext > 0 || in.facts.WeakContext > 0
	switch {
	case hasExpiry && untilExpiry <= 0:
		tier, x = TierExpired, 1+float64(-untilExpiry/(24*time.Hour))/45
		reason = "Expired " + agoText(-untilExpiry)
		if served := in.facts.servedAt(); served != "" {
			reason += " and still served at " + served
		} else if in.facts.OnlyFiles {
			reason += ". No endpoint serves it now"
		}
	case weak:
		tier, x = TierBrokenCrypto, 1
		reason = weakText(in.facts)
		if served := in.facts.servedAt(); served != "" {
			reason += ", served at " + served
		}
	case hasExpiry && untilExpiry <= 30*24*time.Hour && !in.ownerActive:
		tier, x = TierEndingUnowned, 1+float64(30*24*time.Hour-untilExpiry)/float64(10*24*time.Hour)
		reason = "Ends " + inText(untilExpiry) + " and has no owner to renew it"
	case in.facts.Reported >= 70:
		tier, x = TierReported, 0
		reason = fmt.Sprintf("The discovery that found it rates it %d of 100", in.facts.Reported)
	case in.facts.Distrusted != "":
		tier, x = TierDistrusted, 1
		reason = "Issued under " + in.facts.Distrusted + ", which is on the distrust list"
		if in.facts.DistrustWhy != "" {
			reason += " (" + in.facts.DistrustWhy + ")"
		}
	case !in.ownerActive || in.staleRotate || (hasExpiry && untilExpiry <= 30*24*time.Hour):
		tier, x = TierHygiene, 1
		switch {
		case hasExpiry && untilExpiry <= 30*24*time.Hour:
			reason = "Ends " + inText(untilExpiry) + "; its owner renews it"
		case !in.ownerActive:
			reason = "No owner is assigned"
		default:
			reason = "Not rotated for over a year"
		}
	}
	if in.blast >= highBlastRadiusThreshold {
		x += float64(in.blast) / 2
	} else {
		x += float64(in.blast) / 4
	}
	if in.privileged {
		x += 2
	}
	if tier != TierNone && !in.ownerActive && tier != TierEndingUnowned {
		x++
	}
	b := tierBands[tier]
	floor := b.floor
	if in.facts.OnlyFiles && tier != TierReported && tier >= TierDistrusted {
		floor = math.Max(tierBands[TierHygiene].floor, floor-unservedDrop)
	}
	score := floor + b.width*(x/(x+4))
	if tier == TierReported {
		// The detector's own scale carries over: 70 stays 70 and 100 stays just below it.
		score = floor + b.width*float64(min(in.facts.Reported, 100)-70)/30
	}
	return ladderResult{tier: tier, score: round1(score), reason: reason}
}

func weakText(f Facts) string {
	switch {
	case f.WeakReason != "":
		return "Broken cryptography: " + f.WeakReason
	default:
		return "Broken cryptography around it"
	}
}

func agoText(d time.Duration) string {
	days := int(d / (24 * time.Hour))
	switch {
	case days < 1:
		return "today"
	case days == 1:
		return "1 day ago"
	default:
		return fmt.Sprintf("%d days ago", days)
	}
}

func inText(d time.Duration) string {
	days := int(d / (24 * time.Hour))
	switch {
	case days < 1:
		return "today"
	case days == 1:
		return "in 1 day"
	default:
		return fmt.Sprintf("in %d days", days)
	}
}

// firstWeakReason picks the sentence a row leads with from a verdict's key findings.
func firstWeakReason(keyFindings []string) string {
	for _, f := range keyFindings {
		if rest, ok := strings.CutPrefix(f, "weak key: "); ok {
			return rest
		}
	}
	return ""
}
