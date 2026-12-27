// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

// ConfirmDestinationCertificate records a person's word about the certificate in a
// destination's files. requestKey keeps a repeat of one request from recording it twice.
func (o *Orchestrator) ConfirmDestinationCertificate(ctx context.Context, tenantID, requestKey string, confirmed projections.DestinationCertificateConfirmed) error {
	data, err := json.Marshal(confirmed)
	if err != nil {
		return err
	}
	id := uuid.NewSHA1(uuid.NameSpaceOID, []byte("destination-certificate\x00"+tenantID+"\x00"+
		confirmed.TargetID+"\x00"+confirmed.CertificateSHA256+"\x00"+requestKey)).String()
	_, err = o.emitPrepared(ctx, events.Event{ID: id, Type: projections.EventDestinationCertificateConfirmed, TenantID: tenantID, Data: data})
	return err
}
