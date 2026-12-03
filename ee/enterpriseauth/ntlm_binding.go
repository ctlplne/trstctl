// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"unicode/utf16"
)

// NTLM carries no proof of which server the client meant to sign in to unless
// the server checks it. A host a domain account sends NTLM to can pass the
// messages on to trstctl and collect the session (a relay). An NTLMv2
// authenticate message names the service the client addressed
// (MsvAvTargetName) and, over TLS, the server certificate it saw
// (MsvAvChannelBindings). Both sit inside the response the domain controller
// verified, so a relaying host cannot change them. trstctl admits a sign-in
// only when they name trstctl.

const (
	ntlmAVEOL             = 0
	ntlmAVFlags           = 6
	ntlmAVTargetName      = 9
	ntlmAVChannelBindings = 10
	ntlmAVFlagMIC         = 0x2
	// The NTLMv2 response is the 16-byte proof, then a 28-byte header, then
	// the attribute list.
	ntlmV2AttributesOffset = 16 + 28
)

// ntlmAuthenticateFacts are the server-binding facts of an authenticate message.
type ntlmAuthenticateFacts struct {
	TargetName      string
	ChannelBindings []byte
	MIC             bool
}

var errNTLMNotV2 = errors.New("ntlm: the authenticate message is not NTLMv2")

// parseNTLMAuthenticate reads the binding facts from a decoded authenticate
// (type 3) message. An NTLMv1 or LM-only response has no attribute list and is
// refused: nothing in it names the server.
func parseNTLMAuthenticate(raw []byte) (ntlmAuthenticateFacts, error) {
	var facts ntlmAuthenticateFacts
	// Signature (8), type (4), LM response fields (8), NT response fields (8).
	if len(raw) < 28 {
		return facts, errNTLMNotV2
	}
	length := int(binary.LittleEndian.Uint16(raw[20:22]))
	offset := int(binary.LittleEndian.Uint32(raw[24:28]))
	if offset < 28 || length < ntlmV2AttributesOffset+4 || offset > len(raw) || length > len(raw)-offset {
		return facts, errNTLMNotV2
	}
	response := raw[offset : offset+length]
	if response[16] != 1 || response[17] != 1 {
		return facts, errNTLMNotV2
	}
	attributes := response[ntlmV2AttributesOffset:]
	for {
		if len(attributes) < 4 {
			return facts, errors.New("ntlm: the attribute list has no end")
		}
		id := binary.LittleEndian.Uint16(attributes[0:2])
		size := int(binary.LittleEndian.Uint16(attributes[2:4]))
		attributes = attributes[4:]
		if id == ntlmAVEOL {
			return facts, nil
		}
		if size > len(attributes) {
			return facts, errors.New("ntlm: an attribute runs past the message")
		}
		value := attributes[:size]
		attributes = attributes[size:]
		switch id {
		case ntlmAVFlags:
			if size == 4 {
				facts.MIC = binary.LittleEndian.Uint32(value)&ntlmAVFlagMIC != 0
			}
		case ntlmAVTargetName:
			if size%2 != 0 {
				return facts, errors.New("ntlm: the target name is not UTF-16")
			}
			units := make([]uint16, size/2)
			for i := range units {
				units[i] = binary.LittleEndian.Uint16(value[2*i:])
			}
			facts.TargetName = string(utf16.Decode(units))
		case ntlmAVChannelBindings:
			facts.ChannelBindings = append([]byte(nil), value...)
		}
	}
}

// ntlmBindingPolicy is what an authenticate message must name to be admitted.
type ntlmBindingPolicy struct {
	// ServiceNames are the host names clients reach trstctl by. The message's
	// target must be HTTP/<one of them>.
	ServiceNames []string
	// ChannelBinding, when set, is the expected tls-server-end-point binding
	// of the certificate browsers see.
	ChannelBinding []byte
}

func (p ntlmBindingPolicy) admits(raw []byte) error {
	facts, err := parseNTLMAuthenticate(raw)
	if err != nil {
		return err
	}
	if !facts.MIC {
		return errors.New("ntlm: the authenticate message carries no integrity code")
	}
	service, host, found := strings.Cut(facts.TargetName, "/")
	if !found || !strings.EqualFold(service, "HTTP") {
		return errors.New("ntlm: the client did not address an HTTP service")
	}
	// A target may carry a port; the name is what binds.
	if name, _, hasPort := strings.Cut(host, ":"); hasPort {
		host = name
	}
	named := false
	for _, want := range p.ServiceNames {
		if strings.EqualFold(strings.TrimSpace(want), host) {
			named = true
			break
		}
	}
	if !named {
		return errors.New("ntlm: the client addressed another server")
	}
	if len(p.ChannelBinding) != 0 && !bytes.Equal(facts.ChannelBindings, p.ChannelBinding) {
		return errors.New("ntlm: the client saw another server certificate")
	}
	return nil
}
