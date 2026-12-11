// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/switchkit"
)

// Verify both the CA observation and the inventory record before reviewing
// or transferring renewal. An account credential is inventory access only.
func (a *API) resolveSwitchingAccountOrder(ctx context.Context, tenantID string, order store.SwitchingAccountOrder) (store.Certificate, store.Owner, error) {
	var cert store.Certificate
	var owner store.Owner
	scope := authz.Scope{TenantID: tenantID}
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	if !principal.Can(authz.DiscoveryRead, scope) || !principal.Can(authz.CertsRead, scope) || !principal.Can(authz.OwnersRead, scope) {
		return cert, owner, errStatus(http.StatusForbidden, "reviewing a CA account order requires discovery:read, certs:read and owners:read")
	}
	if !validUUIDText(order.RunID) || !validUUIDText(order.OwnerID) {
		return cert, owner, errStatus(http.StatusBadRequest, "select the discovery run and owner by their UUIDs")
	}
	orderNumber, err := strconv.ParseInt(order.OrderID, 10, 64)
	if err != nil || orderNumber < 1 || strconv.FormatInt(orderNumber, 10) != order.OrderID {
		return cert, owner, errStatus(http.StatusBadRequest, "the CA order number must be a positive decimal integer")
	}
	if len(order.Fingerprint) != 64 || strings.Trim(order.Fingerprint, "0123456789abcdef") != "" {
		return cert, owner, errStatus(http.StatusBadRequest, "the order fingerprint must have 64 hexadecimal digits")
	}
	current, err := a.store.CurrentCAAccountOrder(ctx, tenantID, order)
	if err != nil {
		return cert, owner, err
	}
	if !current {
		return cert, owner, errStatus(http.StatusConflict, "the complete CA account read no longer confirms this unmanaged order and fingerprint; refresh the account and review its current certificate")
	}
	cert, err = a.store.GetCertificateByFingerprint(ctx, tenantID, order.Fingerprint)
	if err != nil {
		return cert, owner, err
	}
	if cert.Status != "active" || cert.NotAfter == nil || !cert.NotAfter.After(time.Now()) || cert.IssuanceEventID != "" || cert.IssuanceIdempotencyKey != "" || cert.IssuingExternalCAID != "" || cert.BrokerIssuance != nil {
		return cert, owner, errStatus(http.StatusConflict, "only a current, observed certificate can be transferred from an account; inspect its existing lifecycle")
	}
	pending, err := a.store.PendingCertificateRevocationFingerprints(ctx, tenantID, []string{cert.Fingerprint})
	if err != nil {
		return cert, owner, err
	}
	if pending[cert.Fingerprint] {
		return cert, owner, errStatus(http.StatusConflict, "revocation is pending for this certificate; resolve its issuer decision before moving renewal")
	}
	if cert.OwnerID != nil && *cert.OwnerID != order.OwnerID {
		return cert, owner, errStatus(http.StatusConflict, "the selected owner differs from the certificate's recorded owner; review ownership first")
	}
	owner, err = a.store.GetOwner(ctx, tenantID, order.OwnerID)
	return cert, owner, err
}

func (a *API) accountOrderImportReport(ctx context.Context, tenantID string, req switchingImportRequest) (switchkit.Report, error) {
	if req.Export != "" || len(req.ColumnMap) > 0 {
		return switchkit.Report{}, errStatus(http.StatusBadRequest, "choose an account order or an export file for this import")
	}
	order := req.AccountOrder
	order.RunID = strings.ToLower(strings.TrimSpace(order.RunID))
	order.OwnerID = strings.ToLower(strings.TrimSpace(order.OwnerID))
	order.Fingerprint = strings.ToLower(strings.TrimSpace(order.Fingerprint))
	cert, owner, err := a.resolveSwitchingAccountOrder(ctx, tenantID, *order)
	if err != nil {
		return switchkit.Report{}, err
	}
	var public []byte
	switch {
	case len(req.PublicCertificate) > certinfo.MaxPublicCertificatePEMBytes:
		return switchkit.Report{}, errStatus(http.StatusRequestEntityTooLarge, "the public certificate exceeds the maximum PEM size")
	case req.PublicCertificate != "":
		public, err = certinfo.CanonicalCertificatePEM([]byte(req.PublicCertificate))
		if err != nil {
			return switchkit.Report{}, errStatus(http.StatusBadRequest, "provide exactly one public leaf certificate in PEM format")
		}
	case len(cert.CertificateDER) > 0:
		public = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.CertificateDER})
	default:
		return switchkit.Report{}, errStatus(http.StatusUnprocessableEntity, "the account scan kept the fingerprint only; supply the current public leaf PEM or rescan with certificate retention enabled on the agent channel")
	}
	rows := []switchkit.Row{{Number: 1, ResolvedOwnerID: owner.ID, Fields: map[string]string{"certificate_pem": string(public), "owner_email": owner.Email, "owner_name": owner.Name, "application": owner.ApplicationID}}}
	report := switchkit.Map(rows, switchkit.ExistingOwners{switchkit.OwnerKey(owner.Email, owner.ApplicationID): owner.ID}, time.Now().UTC())
	row := &report.Items[0]
	if row.Fingerprint != cert.Fingerprint {
		return switchkit.Report{}, errStatus(http.StatusConflict, "the supplied public certificate differs from the fingerprint seen on this order")
	}
	if _, err := switchkit.RenewalDNSNames(row.CommonName, row.Fingerprint, row.SANs, row.DER); err != nil {
		return switchkit.Report{}, errWithStatus(http.StatusUnprocessableEntity, err)
	}
	report.MarkKnown(map[string]string{cert.Fingerprint: cert.ID})
	binding, err := json.Marshal(req.AccountOrder)
	if err != nil {
		return switchkit.Report{}, err
	}
	report.Digest = "sha256:" + crypto.SHA256Hex([]byte("switching-account-order-v1\n"+string(binding)+"\n"+report.Digest))
	return report, nil
}
