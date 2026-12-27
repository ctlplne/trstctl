// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/crypto"
)

// signedOutBy is who ends a work session when the identity provider signs its operator out.
const signedOutBy = "identity provider"

type providerKeys struct{ set crypto.JWKS }

func (k providerKeys) Verify(token string) ([]byte, error) { return crypto.VerifyJWT(token, k.set) }

// sessionBinding remembers what a later sign-out from the identity provider names: the issuer,
// its session and when the ID token was made. The token is verified already.
func (l *OIDCLogin) sessionBinding(idToken string) *auth.OIDCSessionBinding {
	payload, err := providerKeys{l.cfg.Verifier.JWKS}.Verify(idToken)
	var claims struct {
		SID string `json:"sid"`
		IAT int64  `json:"iat"`
	}
	if err != nil || json.Unmarshal(payload, &claims) != nil || claims.IAT <= 0 {
		return nil
	}
	return &auth.OIDCSessionBinding{Issuer: l.cfg.Verifier.Issuer, ClientID: l.cfg.ClientID, SID: claims.SID, IssuedAt: claims.IAT}
}

// operatorID is the identifier under which the person behind an identity provider's subject
// works here: their directory account's when one is connected.
func (l *OIDCLogin) operatorID(ctx context.Context, subject string) (string, error) {
	if l.cfg.Verifier.Directory == nil || subject == "" {
		return subject, nil
	}
	identity, err := l.cfg.Verifier.Directory.ResolveOperator(ctx, subject)
	if errors.Is(err, ErrNotFound) {
		return subject, nil
	}
	return identity.ID, err
}

// endWorkSessions ends the person's work sessions in every customer.
func (s *Service) endWorkSessions(ctx context.Context, operatorID string) error {
	if s.work == nil {
		return nil
	}
	customers, err := s.store.ListTenants(ctx)
	if err != nil {
		return err
	}
	for _, customer := range customers {
		if customer.Status == TenantOffboarded {
			continue
		}
		if _, err := s.work.EndProviderOperator(ctx, customer.ID, api.ProviderLeaver{OperatorID: operatorID, By: signedOutBy, SignedOutOnly: true}); err != nil {
			return err
		}
	}
	return nil
}

// backChannelLogout takes the identity provider's word that a person is signed out
// (OpenID Connect Back-Channel Logout): their Provider console sessions end, and their work
// sessions in the customers. The logout token itself is the authentication.
func (h *handler) backChannelLogout(w http.ResponseWriter, r *http.Request) {
	l := h.oidcLogin
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	raw := strings.TrimSpace(r.PostFormValue("logout_token"))
	claims, err := auth.OIDCLogoutVerifier{Issuer: l.cfg.Verifier.Issuer, ClientID: l.cfg.ClientID,
		Keys: providerKeys{l.cfg.Verifier.JWKS}, Replay: l.replay, Now: l.now}.Verify(raw)
	if err != nil {
		writeProviderError(w, operatorInput(errors.New("provider: invalid logout_token")))
		return
	}
	operatorID, err := l.operatorID(r.Context(), claims.Subject)
	if err == nil && operatorID != "" {
		err = h.svc.endWorkSessions(r.Context(), operatorID)
	}
	if err == nil {
		claims.Subject = operatorID
		err = l.sessions.LogoutOIDCContext(r.Context(), claims, crypto.SHA256Hex([]byte(raw)))
	}
	if err != nil {
		// Not confirmed: the identity provider may send the same token again.
		l.replay.Release(claims.JTI)
		http.Error(w, "the sign-out is not confirmed; send it again", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
}
