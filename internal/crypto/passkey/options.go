// SPDX-License-Identifier: BUSL-1.1

package passkey

import "github.com/go-webauthn/webauthn/protocol"

func (p Party) RegistrationOptions(subject string, handle, challenge []byte, existing [][]byte) protocol.PublicKeyCredentialCreationOptions {
	required := true
	exclude := make([]protocol.CredentialDescriptor, 0, len(existing))
	for _, id := range existing {
		exclude = append(exclude, protocol.CredentialDescriptor{Type: protocol.PublicKeyCredentialType, CredentialID: id})
	}
	return protocol.PublicKeyCredentialCreationOptions{
		RelyingParty: protocol.RelyingPartyEntity{CredentialEntity: protocol.CredentialEntity{Name: "trstctl"}, ID: p.id},
		User:         protocol.UserEntity{CredentialEntity: protocol.CredentialEntity{Name: subject}, DisplayName: subject, ID: protocol.URLEncodedBase64(handle)},
		Challenge:    challenge, Parameters: parameters, Timeout: 300000, CredentialExcludeList: exclude,
		AuthenticatorSelection: protocol.AuthenticatorSelection{RequireResidentKey: &required, ResidentKey: "required", UserVerification: "required"},
		Attestation:            protocol.PreferNoAttestation, Extensions: protocol.AuthenticationExtensions{"credProps": true},
	}
}

func (p Party) LoginOptions(challenge []byte) protocol.PublicKeyCredentialRequestOptions {
	return protocol.PublicKeyCredentialRequestOptions{RelyingPartyID: p.id, Challenge: challenge, Timeout: 300000, UserVerification: "required"}
}
