// SPDX-License-Identifier: BUSL-1.1

package weakkey

import (
	"crypto/elliptic"
	"fmt"
	"math/big"
	"math/bits"
	"sync"
)

// The EC check finds a public key Q = k·G whose private scalar k is small, or
// is n − k for a small k (the same x-coordinate, so the same weakness). The
// eMudhra intermediates of October 2026 were all of this kind, with k below
// 256. It covers every |k| ≤ ecSmallScalarBound with baby-step giant-step and
// never a linear scan: a table of the x-coordinates of 1·G … m·G and the points
// 1·M … giantSteps·M (M = m·G), built once per curve, and the x-coordinates of
// Q ± j·M per key, which together need one modular inversion.
const (
	babySteps  = 1 << 16
	giantSteps = 1 << 8
)

// ecSmallScalarBound is the coverage of one search: k = j·m ± i for
// 0 ≤ j ≤ giantSteps and 0 ≤ i ≤ m.
const ecSmallScalarBound = giantSteps*babySteps + babySteps

// ecCurve holds one NIST curve (a = −3) and its two step tables.
type ecCurve struct {
	name   string
	params *elliptic.CurveParams
	once   sync.Once
	baby   map[uint64]uint32 // low 64 bits of x(i·G) → i, for 1 ≤ i ≤ m
	giant  []affine          // j·M for 1 ≤ j ≤ giantSteps, at index j−1
}

// affine is a finite point in affine coordinates.
type affine struct{ x, y *big.Int }

var ecCurves = []*ecCurve{
	{name: "P-224", params: elliptic.P224().Params()},
	{name: "P-256", params: elliptic.P256().Params()},
	{name: "P-384", params: elliptic.P384().Params()},
	{name: "P-521", params: elliptic.P521().Params()},
}

// warmOrder is the order WarmECTables builds the tables in: the curves keys use
// most, first. A process that warms at startup and then checks a P-256 key (a
// signer's first GenerateKeyHandle, the first issuance) waits for the one table
// already under way instead of building its own beside P-224's.
var warmOrder = []string{"P-256", "P-384", "P-521", "P-224"}

// WarmECTables builds every curve's baby-step table now. The small-scalar check
// builds a curve's table on first use, and that costs a few hundred
// milliseconds per curve (seconds under the race detector); a process that
// certifies keys calls this at startup so the first issuance does not pay for
// it. It is safe to call concurrently and more than once.
func WarmECTables() {
	for _, name := range warmOrder {
		for _, c := range ecCurves {
			if c.name == name {
				c.table()
			}
		}
	}
}

func curveFor(params *elliptic.CurveParams) *ecCurve {
	for _, c := range ecCurves {
		if c.params.Name == params.Name {
			return c
		}
	}
	return nil
}

// jpoint is a point in Jacobian coordinates (X/Z², Y/Z³); Z = 0 is the point
// at infinity.
type jpoint struct{ x, y, z *big.Int }

type field struct{ p *big.Int }

func (f field) mod(a *big.Int) *big.Int            { return a.Mod(a, f.p) }
func (f field) mul(a, b *big.Int) *big.Int         { return f.mod(new(big.Int).Mul(a, b)) }
func (f field) sqr(a *big.Int) *big.Int            { return f.mod(new(big.Int).Mul(a, a)) }
func (f field) add(a, b *big.Int) *big.Int         { return f.mod(new(big.Int).Add(a, b)) }
func (f field) sub(a, b *big.Int) *big.Int         { return f.mod(new(big.Int).Sub(a, b)) }
func (f field) small(a *big.Int, k int64) *big.Int { return f.mod(new(big.Int).Mul(a, big.NewInt(k))) }

func infinity() jpoint { return jpoint{x: big.NewInt(1), y: big.NewInt(1), z: new(big.Int)} }

func affinePoint(x, y *big.Int) jpoint {
	return jpoint{x: new(big.Int).Set(x), y: new(big.Int).Set(y), z: big.NewInt(1)}
}

// double is dbl-2001-b for a = −3.
func (f field) double(p jpoint) jpoint {
	if p.z.Sign() == 0 || p.y.Sign() == 0 {
		return infinity()
	}
	delta := f.sqr(p.z)
	gamma := f.sqr(p.y)
	beta := f.mul(p.x, gamma)
	alpha := f.small(f.mul(f.sub(p.x, delta), f.add(p.x, delta)), 3)
	x3 := f.sub(f.sqr(alpha), f.small(beta, 8))
	z3 := f.sub(f.sub(f.sqr(f.add(p.y, p.z)), gamma), delta)
	y3 := f.sub(f.mul(alpha, f.sub(f.small(beta, 4), x3)), f.small(f.sqr(gamma), 8))
	return jpoint{x: x3, y: y3, z: z3}
}

// addAffine adds the affine point (qx, qy) to p (mixed Jacobian addition),
// including the doubling and inverse cases.
func (f field) addAffine(p jpoint, qx, qy *big.Int) jpoint {
	if p.z.Sign() == 0 {
		return affinePoint(qx, qy)
	}
	z1z1 := f.sqr(p.z)
	u2 := f.mul(qx, z1z1)
	s2 := f.mul(qy, f.mul(p.z, z1z1))
	h := f.sub(u2, p.x)
	r := f.sub(s2, p.y)
	if h.Sign() == 0 {
		if r.Sign() == 0 {
			return f.double(p)
		}
		return infinity()
	}
	hh := f.sqr(h)
	hhh := f.mul(h, hh)
	v := f.mul(p.x, hh)
	x3 := f.sub(f.sub(f.sqr(r), hhh), f.add(v, v))
	y3 := f.sub(f.mul(r, f.sub(v, x3)), f.mul(p.y, hhh))
	z3 := f.mul(p.z, h)
	return jpoint{x: x3, y: y3, z: z3}
}

// inverses returns 1/z for every z (all non-zero) with one modular inversion
// (Montgomery's trick).
func (f field) inverses(zs []*big.Int) []*big.Int {
	out := make([]*big.Int, len(zs))
	if len(zs) == 0 {
		return out
	}
	prefix := make([]*big.Int, len(zs))
	prefix[0] = new(big.Int).Set(zs[0])
	for i := 1; i < len(zs); i++ {
		prefix[i] = f.mul(prefix[i-1], zs[i])
	}
	inv := new(big.Int).ModInverse(prefix[len(zs)-1], f.p)
	for i := len(zs) - 1; i > 0; i-- {
		out[i] = f.mul(inv, prefix[i-1])
		inv = f.mul(inv, zs[i])
	}
	out[0] = inv
	return out
}

// affine converts p (z ≠ 0) with a precomputed 1/z.
func (f field) affine(p jpoint, zinv *big.Int) (x, y *big.Int) {
	zinv2 := f.sqr(zinv)
	return f.mul(p.x, zinv2), f.mul(p.y, f.mul(zinv2, zinv))
}

// scalarBaseMult computes k·G for k ≥ 1 by double-and-add. It is used for the
// table's giant step and to confirm a candidate scalar exactly; both scalars
// are small, so this is not a general-purpose (or constant-time) routine.
func (c *ecCurve) scalarBaseMult(k *big.Int) (x, y *big.Int, ok bool) {
	f := field{p: c.params.P}
	acc := infinity()
	for i := k.BitLen() - 1; i >= 0; i-- {
		acc = f.double(acc)
		if k.Bit(i) == 1 {
			acc = f.addAffine(acc, c.params.Gx, c.params.Gy)
		}
	}
	if acc.z.Sign() == 0 {
		return nil, nil, false
	}
	x, y = f.affine(acc, new(big.Int).ModInverse(acc.z, c.params.P))
	return x, y, true
}

// low64 returns the low 64 bits of x ≥ 0.
func low64(x *big.Int) uint64 {
	var low uint64
	for i, word := range x.Bits() {
		if i*bits.UintSize >= 64 {
			break
		}
		low |= uint64(word) << (i * bits.UintSize)
	}
	return low
}

func (c *ecCurve) table() {
	c.once.Do(func() {
		baby := c.multiples(c.params.Gx, c.params.Gy, babySteps)
		c.baby = make(map[uint64]uint32, babySteps)
		for i, p := range baby {
			key := low64(p.x)
			if _, taken := c.baby[key]; !taken {
				c.baby[key] = uint32(i + 1) // #nosec G115 -- the baby-step index is below 2^16, so it fits a uint32 (CWE-190)
			}
		}
		m := baby[babySteps-1]
		c.giant = c.multiples(m.x, m.y, giantSteps)
	})
}

// multiples returns 1·P … n·P for P = (px, py). None is the point at infinity:
// n is far below the group order.
func (c *ecCurve) multiples(px, py *big.Int, n int) []affine {
	f := field{p: c.params.P}
	points := make([]jpoint, n)
	zs := make([]*big.Int, n)
	p := affinePoint(px, py)
	for i := range points {
		points[i], zs[i] = p, p.z
		p = f.addAffine(p, px, py)
	}
	out := make([]affine, n)
	for i, zinv := range f.inverses(zs) {
		out[i].x, out[i].y = f.affine(points[i], zinv)
	}
	return out
}

// search is the working space of one small-scalar search. Every value in it is
// derived from a public key.
type search struct {
	product, quotient     big.Int
	acc, inv, num, lambda big.Int
	x                     big.Int
	diff, prefix          [giantSteps]big.Int
}

var searches = sync.Pool{New: func() any { return new(search) }}

// mod sets z = a mod p, for a of either sign. a must not be z.
func (w *search) mod(z, a, p *big.Int) {
	w.quotient.QuoRem(a, p, z)
	if z.Sign() < 0 {
		z.Add(z, p)
	}
}

// mul sets z = a·b mod p. z may be a or b.
func (w *search) mul(z, a, b, p *big.Int) {
	w.mod(z, w.product.Mul(a, b), p)
}

// smallScalar returns s with Q = s·G and 0 < |s| ≤ ecSmallScalarBound, or 0
// when the key is not of that form. A negative s means the private key is
// n − |s|.
//
// Q − j·M and Q + j·M are both a chord from Q to a point with the x-coordinate
// of j·M, so they share the denominator x(Q) − x(j·M), and Montgomery's trick
// turns all of them into one modular inversion.
func (c *ecCurve) smallScalar(qx, qy *big.Int) int64 {
	c.table()
	w := searches.Get().(*search)
	defer searches.Put(w)
	p := c.params.P
	const m = int64(babySteps)

	var candidates []int64
	if b, ok := c.baby[low64(qx)]; ok { // Q = ±i·G
		candidates = append(candidates, int64(b), -int64(b))
	}
	w.acc.SetInt64(1)
	for i := range c.giant {
		d := &w.diff[i]
		if d.Sub(qx, c.giant[i].x); d.Sign() < 0 {
			d.Add(d, p)
		}
		if d.Sign() == 0 { // Q = ±j·M
			j := int64(i + 1)
			candidates = append(candidates, j*m, -j*m)
			continue
		}
		w.prefix[i].Set(&w.acc)
		w.mul(&w.acc, &w.acc, d, p)
	}
	w.inv.ModInverse(&w.acc, p)
	for i := len(c.giant) - 1; i >= 0; i-- {
		d, g, j := &w.diff[i], c.giant[i], int64(i+1)
		if d.Sign() == 0 {
			continue
		}
		w.mul(&w.acc, &w.inv, &w.prefix[i], p) // 1/d
		w.mul(&w.inv, &w.inv, d, p)
		// Q − j·M = ±i·G gives j·m ± i.
		if b, ok := c.baby[w.chord(&w.acc, w.num.Add(qy, g.y), qx, g.x, p)]; ok {
			candidates = append(candidates, j*m+int64(b), j*m-int64(b))
		}
		// Q + j·M = ±i·G gives −j·m ± i.
		if b, ok := c.baby[w.chord(&w.acc, w.num.Sub(qy, g.y), qx, g.x, p)]; ok {
			candidates = append(candidates, int64(b)-j*m, -int64(b)-j*m)
		}
	}
	for _, s := range candidates {
		if s == 0 {
			continue
		}
		abs := s
		if abs < 0 {
			abs = -abs
		}
		x, y, ok := c.scalarBaseMult(big.NewInt(abs))
		if !ok || x.Cmp(qx) != 0 {
			continue
		}
		if s > 0 && y.Cmp(qy) == 0 {
			return s
		}
		if s < 0 && new(big.Int).Sub(c.params.P, y).Cmp(qy) == 0 {
			return s
		}
	}
	return 0
}

// chord returns the low 64 bits of the x-coordinate of the sum of two points
// with x-coordinates x1 and x2, where num is the difference of their
// y-coordinates and dinv the inverse of the difference of their x-coordinates:
// λ = num·dinv, x = λ² − x1 − x2.
func (w *search) chord(dinv, num, x1, x2, p *big.Int) uint64 {
	w.mul(&w.lambda, num, dinv, p)
	w.product.Mul(&w.lambda, &w.lambda)
	w.product.Sub(&w.product, x1)
	w.product.Sub(&w.product, x2)
	w.mod(&w.x, &w.product, p)
	return low64(&w.x)
}

// checkEC reports a small private scalar.
func checkEC(params *elliptic.CurveParams, qx, qy *big.Int) []Finding {
	c := curveFor(params)
	if c == nil {
		return nil
	}
	s := c.smallScalar(qx, qy)
	if s == 0 {
		return nil
	}
	if s > 0 {
		return []Finding{{Check: CheckECSmallScalar, Reason: fmt.Sprintf("the %s public key is %d·G: its private key is %d, which anyone can recover", c.name, s, s)}}
	}
	return []Finding{{Check: CheckECSmallScalar, Reason: fmt.Sprintf("the %s public key is −%d·G: its private key is n − %d, which anyone can recover", c.name, -s, -s)}}
}
