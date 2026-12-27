// SPDX-License-Identifier: BUSL-1.1

package risk

import (
	"fmt"
	"math"
	"strings"
	"time"
)

// Rung is how urgent a credential's worst problem is. The rungs are ordered the way a
// PKI engineer would defend: a certificate that is expired and still in service comes
// first, then broken cryptography in service, then a certificate that ends soon with
// nobody to renew it, then one that ends within a week and waits for its owner, then a
// distrusted issuer, then a missing owner or a stale rotation.
type Rung int

const (
	RungNone Rung = iota
	RungHygiene
	RungDistrusted
	RungReported
	RungEndingSoon
	RungEndingUnowned
	RungBrokenCrypto
	RungExpired
)

// band is the span of contextual scores a rung owns. A credential's place inside it grows
// with how much its other evidence adds, and never reaches the top, so two credentials of
// one rung are told apart and a rung never climbs over the one above it.
type band struct{ floor, width float64 }

var rungBands = map[Rung]band{
	RungExpired:       {92, 7.9},
	RungBrokenCrypto:  {85, 6.9},
	RungEndingUnowned: {75, 9.9},
	RungEndingSoon:    {70, 4.9},
	RungDistrusted:    {66, 8.9},
	RungReported:      {70, 29.9},
	RungHygiene:       {35, 29},
	RungNone:          {0, 34},
}

// unservedDrop lowers the problems of a certificate that no endpoint serves: a copy in a
// file is a smaller risk than the same certificate answering connections.
const unservedDrop = 30

// closedSiteScore ranks the leftover file of a closed site below everything that needs work.
const closedSiteScore = 5

// endingSoon is when a certificate that a person has to renew stops being routine work.
const endingSoon = 7 * 24 * time.Hour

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
	Weak       bool
	WeakReason string
	// WeakCount is how many separate problems the key and the signature have.
	WeakCount   int
	Distrusted  string
	DistrustWhy string
	// Reported is the risk a detector gave a finding that is not a certificate or a key file
	// (a leaked secret, an exposed token, a cloud key). It places the finding from 70 to 99.9.
	Reported int
	// WeakContext counts weak cryptographic assets around the credential in the graph.
	WeakContext int
	// Renewing holds for a certificate that ends soon and that trstctl or its own client renews
	// in time, so its end is nobody's work.
	Renewing bool
	// Locked holds for a key file that needs its passphrase: whoever reads the file does
	// not hold the key yet.
	Locked bool
	// ClosedSite holds for a certificate file that is left on a host after its site was taken
	// out of service. Nothing uses it, so what is left is to delete it.
	ClosedSite bool
	// NeedsRenewal holds for a certificate that is not meant to end by itself: when it ends
	// soon and nothing renews it in time, somebody has to.
	NeedsRenewal bool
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

// ladderInput is everything the rung decision reads.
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

// ladderResult is a credential's rung, its score and the sentence that says why.
type ladderResult struct {
	rung   Rung
	score  float64
	reason string
}

func classify(in ladderInput) ladderResult {
	rung, reason, x := RungNone, "No expiry, key, issuer or owner problem found.", 0.0
	untilExpiry := in.expiresAt.Sub(in.now)
	hasExpiry := !in.expiresAt.IsZero()
	endsSoon := hasExpiry && untilExpiry <= 30*24*time.Hour
	if endsSoon && untilExpiry > 0 && in.facts.Renewing {
		endsSoon = false
		reason = "Ends " + inText(untilExpiry) + " and is renewed before that without anybody"
	}
	// Only the credential's own key and signature make it broken cryptography. A weak asset on
	// the same host reaches many credentials, and must not lift each of them to the top.
	weak := in.facts.Weak
	weakAround := max(in.weakContext, in.facts.WeakContext)
	if in.facts.ClosedSite {
		return ladderResult{rung: RungNone, score: closedSiteScore, reason: "The site was taken out of service. The file can be deleted"}
	}
	switch {
	case hasExpiry && untilExpiry <= 0:
		rung, x = RungExpired, 1+float64(-untilExpiry/(24*time.Hour))/45
		reason = "Expired " + agoText(-untilExpiry)
		if served := in.facts.servedAt(); served != "" {
			reason += " and still served at " + served
		} else if in.facts.OnlyFiles {
			reason += ". No endpoint serves it now"
		}
	case weak:
		rung, x = RungBrokenCrypto, 1+0.5*float64(max(in.facts.WeakCount, 1)-1)
		reason = weakText(in.facts)
		if served := in.facts.servedAt(); served != "" {
			reason += ", served at " + served
		}
	case endsSoon && !in.ownerActive:
		rung, x = RungEndingUnowned, 1+float64(30*24*time.Hour-untilExpiry)/float64(10*24*time.Hour)
		reason = "Ends " + inText(untilExpiry) + " and has no owner to renew it"
	case in.facts.Reported >= 70:
		rung, x = RungReported, 0
		reason = fmt.Sprintf("The discovery that found it rates it %d of 100", in.facts.Reported)
	case endsSoon && in.facts.NeedsRenewal && untilExpiry <= endingSoon:
		rung, x = RungEndingSoon, 1+float64(endingSoon-untilExpiry)/float64(2*24*time.Hour)
		reason = "Ends " + inText(untilExpiry) + "; its owner has to renew it"
	case in.facts.Distrusted != "":
		rung, x = RungDistrusted, 1
		reason = "Issued under " + in.facts.Distrusted + ", which is on the distrust list"
		if in.facts.DistrustWhy != "" {
			reason += " (" + in.facts.DistrustWhy + ")"
		}
	case !in.ownerActive || in.staleRotate || endsSoon:
		rung, x = RungHygiene, 1
		switch {
		case endsSoon:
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
	if rung != RungNone {
		x += float64(min(weakAround, 4)) / 4
	}
	if in.privileged {
		x += 2
	}
	if rung != RungNone && !in.ownerActive && rung != RungEndingUnowned {
		x++
	}
	if in.facts.Locked {
		x /= 2
		reason = strings.TrimSuffix(reason, ".") + ". The key file needs its passphrase, so it ranks below a plain one"
	}
	b := rungBands[rung]
	floor := b.floor
	if in.facts.OnlyFiles && rung != RungReported && rung >= RungDistrusted {
		floor = math.Max(rungBands[RungHygiene].floor, floor-unservedDrop)
	}
	score := floor + b.width*(x/(x+4))
	if rung == RungReported {
		// The detector's own scale carries over: 70 stays 70 and 100 stays just below it.
		score = floor + b.width*float64(min(in.facts.Reported, 100)-70)/30
	}
	return ladderResult{rung: rung, score: round1(score), reason: reason}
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
