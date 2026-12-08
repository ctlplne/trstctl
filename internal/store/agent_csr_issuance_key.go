// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/tenantview"
)

// The issuance key of a host agent's CSR (C0543, M0067) has two shapes:
//
//	agentcsr:<job>:<slot>:<csr digest>            legacy: <job> is the raw outbox row
//	agentcsr:v2:<ref>:<slot>:<csr digest>         <ref> is the tenant's keyed reference
//
// The key is stored in certificates.issuance_idempotency_key and written into
// the tenant-readable certificate.recorded event, so a raw row (a counter of
// every tenant's outbound work) must not appear in a key a new signing makes.
// Keys already stored keep their legacy shape; every matcher and parser here
// accepts both. An external CA's row appends ":external-ca:<authority>".
//
// Matching is by whole segment, never by text prefix of a counter: a reference
// is a 16-digit number, and the decimal text of one number can begin another's.
const (
	agentCSRKeyPrefix = "agentcsr:"
	agentCSRV2Tag     = "v2"
)

// AgentCSRLegacyKey is the key an earlier release used for job, with the raw
// row ID. It is a lookup key for work that began before the change: new
// signing never writes it unless that work is already recorded under it.
func AgentCSRLegacyKey(jobID int64, slot int, digest string) string {
	return agentCSRKeyPrefix + strconv.FormatInt(jobID, 10) + ":" + strconv.Itoa(slot) + ":" + digest
}

// AgentCSRRefText is the decimal text of the tenant's reference for job. It is
// empty when the job cannot be scrambled (no key, or an ID outside the range):
// the raw counter is never returned in its place.
func AgentCSRRefText(tenantID string, jobID int64) string {
	ref := tenantview.EncodeRef(tenantID, tenantview.OutboxID, jobID)
	if !tenantview.IsRef(ref) {
		return ""
	}
	return strconv.FormatInt(ref, 10)
}

// AgentCSRKey is the key a new signing of job's CSR uses: the tenant's
// reference stands in for the raw row ID. ok is false when the job cannot be
// referenced; the caller must refuse rather than fall back to the raw ID.
func AgentCSRKey(tenantID string, jobID int64, slot int, digest string) (string, bool) {
	ref := AgentCSRRefText(tenantID, jobID)
	if ref == "" {
		return "", false
	}
	return agentCSRKeyPrefix + agentCSRV2Tag + ":" + ref + ":" + strconv.Itoa(slot) + ":" + digest, true
}

// agentCSRKeyParts splits a key into the job segment (raw ID text or the
// reference text), whether it is the reference shape, and the text after it
// (slot, digest, optional authority suffix).
func agentCSRKeyParts(key string) (job string, v2 bool, rest string, ok bool) {
	body, found := strings.CutPrefix(strings.TrimSpace(key), agentCSRKeyPrefix)
	if !found {
		return "", false, "", false
	}
	first, after, found := strings.Cut(body, ":")
	if !found || first == "" {
		return "", false, "", false
	}
	if first != agentCSRV2Tag {
		return first, false, after, true
	}
	ref, after, found := strings.Cut(after, ":")
	if !found || ref == "" {
		return "", false, "", false
	}
	return ref, true, after, true
}

func isDecimal(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// AgentCSRKeyShape reports the shape of an agent CSR key without a tenant:
// legacy (a raw row ID in the job segment), v2 (a reference-sized number in
// the reference segment) or neither. A key that is not an agent CSR key is
// neither, so callers leave it alone.
func AgentCSRKeyShape(key string) (legacy, v2 bool) {
	job, isV2, rest, ok := agentCSRKeyParts(key)
	if !ok || !isDecimal(job) || rest == "" {
		return false, false
	}
	n, err := strconv.ParseInt(job, 10, 64)
	if err != nil || n <= 0 {
		return false, false
	}
	if isV2 {
		return false, tenantview.IsRef(n)
	}
	return n < tenantview.RefBase, false
}

// AgentCSRJobID reads the renewal job an agent-CSR certificate was issued for
// from its issuance key, in either shape. ok is false for any other key, for
// a legacy key whose job is not a raw row ID, and for a reference this
// deployment did not make for the tenant.
func AgentCSRJobID(tenantID, issuanceKey string) (int64, bool) {
	job, isV2, rest, ok := agentCSRKeyParts(issuanceKey)
	if !ok || rest == "" || !isDecimal(job) {
		return 0, false
	}
	n, err := strconv.ParseInt(job, 10, 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	if !isV2 {
		if n >= tenantview.RefBase {
			return 0, false
		}
		return n, true
	}
	if !tenantview.IsRef(n) {
		return 0, false
	}
	id, ok := tenantview.DecodeRef(tenantID, tenantview.OutboxID, n)
	return id, ok
}

// AgentCSRKeyMatches reports whether key is an agent CSR key of job for the
// given slot, in either shape. The slot and the job are whole segments: a key
// of job 12 never matches job 123, and a reference never matches by its digits.
func AgentCSRKeyMatches(tenantID, key string, jobID int64, slot int) bool {
	job, isV2, rest, ok := agentCSRKeyParts(key)
	if !ok || jobID <= 0 {
		return false
	}
	slotText, tail, found := strings.Cut(rest, ":")
	if !found || tail == "" || slotText != strconv.Itoa(slot) {
		return false
	}
	if isV2 {
		ref := AgentCSRRefText(tenantID, jobID)
		return ref != "" && job == ref
	}
	return job == strconv.FormatInt(jobID, 10)
}

// agentCSRJobSegments are the two job-segment texts one job's keys can carry:
// the raw ID of the legacy shape and the reference of the v2 shape (empty when
// the job cannot be referenced).
func agentCSRJobSegments(tenantID string, jobID int64) (legacy, ref string) {
	return strconv.FormatInt(jobID, 10), AgentCSRRefText(tenantID, jobID)
}
