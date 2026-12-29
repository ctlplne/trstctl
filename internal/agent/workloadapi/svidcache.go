// SPDX-License-Identifier: BUSL-1.1

package workloadapi

import (
	"context"
	"errors"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/protocols/spiffe/workloadpb"
	"trstctl.com/trstctl/internal/protocols/spiffe/workloadstream"
)

// maxCachedWorkloads bounds the identities this agent keeps keys for. Each
// holds a locked-memory key until its certificate expires.
const maxCachedWorkloads = 256

var errRetired = errors.New("workloadapi: this SVID was replaced")

// issued is one set of SVIDs and the key this host made for it. The key stays
// in locked memory for the life of the certificate so that a workload that
// reconnects gets the certificate that is still good, not a new one.
type issued struct {
	mu       sync.Mutex
	key      *crypto.LockedSigner
	set      *SVIDSet
	renewAt  time.Time
	notAfter time.Time
	// terms is the digest of each entry, as far as this host knew it when it
	// asked, on which these identities are served.
	terms map[string]string
}

// newIssued takes ownership of key. It destroys the key when the set holds no
// usable certificate.
func newIssued(key *crypto.LockedSigner, set *SVIDSet) (*issued, error) {
	var notAfter time.Time
	for i, svid := range set.X509 {
		if len(svid.CertChainDER) == 0 {
			key.Destroy()
			return nil, status.Error(codes.Internal, "workloadapi: the control plane returned an SVID without a certificate")
		}
		_, na, err := crypto.CertValidity(svid.CertChainDER[0])
		if err != nil {
			key.Destroy()
			return nil, status.Errorf(codes.Internal, "workloadapi: inspect issued SVID: %v", err)
		}
		if i == 0 || na.Before(notAfter) {
			notAfter = na
		}
	}
	if !notAfter.After(time.Now()) {
		key.Destroy()
		return nil, status.Error(codes.Internal, "workloadapi: the control plane returned an expired SVID")
	}
	return &issued{key: key, set: set, renewAt: workloadstream.RenewAt(time.Now(), notAfter), notAfter: notAfter}, nil
}

// response builds what the workload receives. The private keys in it are the
// caller's to wipe.
func (i *issued) response() (*workloadpb.X509SVIDResponse, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.key == nil {
		return nil, errRetired
	}
	keyPKCS8, err := i.key.PKCS8()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "workloadapi: marshal workload key: %v", err)
	}
	defer secret.Wipe(keyPKCS8)
	resp := &workloadpb.X509SVIDResponse{}
	for _, svid := range i.set.X509 {
		resp.Svids = append(resp.Svids, &workloadpb.X509SVID{
			SpiffeId:    svid.SPIFFEID,
			X509Svid:    concatDER(svid.CertChainDER),
			X509SvidKey: append([]byte(nil), keyPKCS8...),
			Bundle:      concatDER(i.set.Bundle),
			Hint:        svid.Hint,
		})
	}
	return resp, nil
}

func (i *issued) retired() bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.key == nil
}

// withdrawn says whether one of these identities may no longer be served on the
// terms it was issued on. It learns the terms of an entry it did not know yet.
func (i *issued) withdrawn(allowed map[string]string) bool {
	for _, svid := range i.set.X509 {
		now, ok := allowed[svid.SPIFFEID]
		if !ok || (i.terms[svid.SPIFFEID] != "" && i.terms[svid.SPIFFEID] != now) {
			return true
		}
		if i.terms == nil {
			i.terms = map[string]string{}
		}
		i.terms[svid.SPIFFEID] = now
	}
	return false
}

// withdraw forgets the key of every identity that allowed no longer covers, and
// reports whether there was one.
func (c *svidCache) withdraw(allowed map[string]string) bool {
	c.mu.Lock()
	slots := make([]*svidSlot, 0, len(c.slots))
	for _, slot := range c.slots {
		slots = append(slots, slot)
	}
	c.mu.Unlock()
	any := false
	for _, slot := range slots {
		// A mint in flight holds this lock; its identities are checked after it.
		slot.mu.Lock()
		if slot.cur != nil && slot.cur.withdrawn(allowed) {
			slot.cur.retire()
			slot.cur, any = nil, true
		}
		slot.mu.Unlock()
	}
	return any
}

// retire wipes the key. A stream that still holds this issued value asks the
// cache for the current one.
func (i *issued) retire() {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.key != nil {
		i.key.Destroy()
		i.key = nil
	}
}

// svidCache holds the current SVIDs per attested workload.
type svidCache struct {
	mu    sync.Mutex
	slots map[string]*svidSlot
}

type svidSlot struct {
	mu  sync.Mutex
	cur *issued
}

func newSVIDCache() *svidCache { return &svidCache{slots: map[string]*svidSlot{}} }

// current returns the workload's SVIDs, minting through mint only when it has
// none, or when the ones it has are past half of their life. Calls for the same
// workload wait for one another, so one renewal serves every open stream.
func (c *svidCache) current(ctx context.Context, key string, mint func(context.Context) (*issued, error)) (*issued, error) {
	slot, err := c.slot(key)
	if err != nil {
		return nil, err
	}
	slot.mu.Lock()
	defer slot.mu.Unlock()
	if slot.cur != nil && time.Now().Before(slot.cur.renewAt) {
		return slot.cur, nil
	}
	next, err := mint(ctx)
	if err != nil {
		return nil, err
	}
	if slot.cur != nil {
		slot.cur.retire()
	}
	slot.cur = next
	return next, nil
}

func (c *svidCache) slot(key string) (*svidSlot, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if slot := c.slots[key]; slot != nil {
		return slot, nil
	}
	if len(c.slots) >= maxCachedWorkloads {
		c.sweepLocked()
		if len(c.slots) >= maxCachedWorkloads {
			return nil, status.Error(codes.ResourceExhausted, "workloadapi: too many workloads hold an identity on this host")
		}
	}
	slot := &svidSlot{}
	c.slots[key] = slot
	return slot, nil
}

// sweepLocked drops identities whose certificates have expired.
func (c *svidCache) sweepLocked() {
	for key, slot := range c.slots {
		if !slot.mu.TryLock() {
			continue
		}
		if slot.cur == nil || !time.Now().Before(slot.cur.notAfter) {
			if slot.cur != nil {
				slot.cur.retire()
			}
			delete(c.slots, key)
		}
		slot.mu.Unlock()
	}
}

// close wipes every key.
func (c *svidCache) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, slot := range c.slots {
		slot.mu.Lock()
		if slot.cur != nil {
			slot.cur.retire()
		}
		slot.mu.Unlock()
		delete(c.slots, key)
	}
}
