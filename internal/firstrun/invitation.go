// SPDX-License-Identifier: BUSL-1.1

package firstrun

import (
	"encoding/base64"
	"errors"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// AdministratorInvitationCode returns the same link secret to the issuing
// administrator on a retry. The invitation ID is a new random UUID for each
// grant. The event and the database keep only the hash of the returned bytes.
func AdministratorInvitationCode(key []byte, tenant, issuerRef, subjectRef, invitationID string) ([]byte, error) {
	if len(key) < 32 {
		return nil, errors.New("administrator invitations require a deployment authentication key")
	}
	parts := []string{"trstctl/local-admin-invitation/v1", tenant, issuerRef, subjectRef, invitationID}
	for _, part := range parts[1:] {
		if part == "" || strings.ContainsRune(part, 0) {
			return nil, errors.New("administrator invitation binding is missing or invalid")
		}
	}
	mac := crypto.HMACSHA256(key, []byte(strings.Join(parts, "\x00")))
	defer secret.Wipe(mac)
	code := make([]byte, base64.RawURLEncoding.EncodedLen(len(mac)))
	base64.RawURLEncoding.Encode(code, mac)
	return code, nil
}

// AdministratorAcceptanceDigest lets one browser retry an interrupted POST
// without turning the receipt into another password verifier. Length framing
// keeps the request binding unambiguous even for arbitrary passphrase bytes.
func AdministratorAcceptanceDigest(key []byte, tenant, id, subject, command string, pass []byte) []byte {
	if len(key) < 32 || tenant == "" || id == "" || subject == "" || command == "" || len(pass) == 0 {
		return nil
	}
	input := []byte("trstctl/administrator-invitation/accept/v1")
	for _, part := range [][]byte{[]byte(tenant), []byte(id), []byte(subject), []byte(command), pass} {
		input = strconv.AppendInt(input, int64(len(part)), 10)
		input = append(input, ':')
		input = append(input, part...)
	}
	defer secret.Wipe(input)
	return crypto.HMACSHA256(key, input)
}
