// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
)

// reportWorkerSigner stands in for the licensed isolated report signer.
type reportWorkerSigner struct {
	key         crypto.DigestSigner
	calls       atomic.Int32
	fail        atomic.Bool
	unavailable atomic.Bool
}

func (s *reportWorkerSigner) ExportEvidencePack(context.Context, string, api.ComplianceFramework) (api.ComplianceEvidencePack, error) {
	return api.ComplianceEvidencePack{}, errors.New("unexpected evidence-pack export")
}

func (s *reportWorkerSigner) SignScheduledManifest(_ context.Context, manifest json.RawMessage) (json.RawMessage, error) {
	s.calls.Add(1)
	if s.unavailable.Load() {
		return nil, status.Error(codes.Unavailable, "test isolated signer unavailable")
	}
	if s.fail.Load() {
		return nil, errors.New("test signer unavailable")
	}
	signature, err := crypto.SignMessage(s.key, manifest)
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Manifest     json.RawMessage `json:"manifest"`
		Signature    []byte          `json:"signature"`
		PublicKeyDER []byte          `json:"public_key_der"`
	}{manifest, signature, s.key.Public().DER})
}

func (s *reportWorkerSigner) ScheduledVerificationKeyDER() []byte { return s.key.Public().DER }

// evidencePackReportSigner also answers an evidence pack export.
type evidencePackReportSigner struct{ *reportWorkerSigner }

func (s evidencePackReportSigner) ExportEvidencePack(_ context.Context, _ string, framework api.ComplianceFramework) (api.ComplianceEvidencePack, error) {
	return api.ComplianceEvidencePack{
		Format: api.ComplianceEvidencePackFormat, Framework: string(framework),
		SignedExport: json.RawMessage(`{"manifest":{"framework":"` + string(framework) + `"},"signature":"AQ=="}`),
		PublicKeyDER: s.key.Public().DER,
	}, nil
}
