// SPDX-License-Identifier: BUSL-1.1

package succession

import (
	"errors"
	"time"
)

// workload_structure.go is the one definition of what an ordinary workload-held
// succession commitment looks like structurally. The workload agent applies it
// before it co-signs the predecessor side, and the isolated signer applies the same
// function before it signs the successor's possession proof, so the two cannot
// drift. The agent keeps its own sentinel errors and maps these onto them.

// WorkloadMaxValidity is the longest validity window an ordinary workload-held
// succession commitment may carry.
const WorkloadMaxValidity = 366 * 24 * time.Hour

// WorkloadCommitmentVersion is the only commitment format used for a workload-held
// succession.
const WorkloadCommitmentVersion = 2

// Structural refusals returned by CheckWorkloadHeldStructure.
var (
	ErrWorkloadEpochNotNext          = errors.New("succession: workload-held commitment epoch is not the predecessor epoch plus one")
	ErrWorkloadRecordTypeNotAllowed  = errors.New("succession: workload-held commitment carries a record type")
	ErrWorkloadDelegationPathPresent = errors.New("succession: workload-held commitment carries a delegation path")
	ErrWorkloadAuthzDigestPresent    = errors.New("succession: workload-held commitment carries an authorization digest")
	ErrWorkloadAttestationEvidence   = errors.New("succession: workload-held commitment carries custody attestation evidence")
	ErrWorkloadCommitmentVersion     = errors.New("succession: workload-held commitment is not version 2")
	ErrWorkloadHashAlg               = errors.New("succession: workload-held commitment hash algorithm is not SHA-256")
	ErrWorkloadValidityWindow        = errors.New("succession: workload-held commitment validity window is empty or too long")
)

// CheckWorkloadHeldStructure refuses a commitment whose shape an ordinary
// workload-held succession never has (N0071). It is a pure function of the fields;
// the clock check stays with each caller.
func CheckWorkloadHeldStructure(f CommitmentFields) error {
	if f.Epoch == 0 || f.Epoch != f.PredecessorEpoch+1 {
		return ErrWorkloadEpochNotNext
	}
	if f.RecordType != "" {
		return ErrWorkloadRecordTypeNotAllowed
	}
	if f.DelegationPath != "" {
		return ErrWorkloadDelegationPathPresent
	}
	if len(f.AuthzDigest) != 0 {
		return ErrWorkloadAuthzDigestPresent
	}
	if len(f.AttestationEvidenceDigest) != 0 || f.AttestationType != "" {
		return ErrWorkloadAttestationEvidence
	}
	if f.CommitmentVersion != WorkloadCommitmentVersion {
		return ErrWorkloadCommitmentVersion
	}
	if f.HashAlg != HashAlgSHA256 {
		return ErrWorkloadHashAlg
	}
	if f.NotAfter <= f.NotBefore || f.NotAfter-f.NotBefore > int64(WorkloadMaxValidity/time.Second) {
		return ErrWorkloadValidityWindow
	}
	return nil
}
