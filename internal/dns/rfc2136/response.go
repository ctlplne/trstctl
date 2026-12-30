// SPDX-License-Identifier: BUSL-1.1

package rfc2136

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/miekg/dns"

	"trstctl.com/trstctl/internal/crypto"
)

// dns handles the wire format and TSIG time window. The existing crypto
// boundary keeps the shared key in bytes and compares the complete MAC.
type updateVerifier struct{ key []byte }

func (v updateVerifier) Generate(msg []byte, rr *dns.TSIG) ([]byte, error) {
	if !strings.EqualFold(rr.Algorithm, tsigAlg) {
		return nil, dns.ErrKeyAlg
	}
	return crypto.HMACSHA256(v.key, msg), nil
}

func (v updateVerifier) Verify(msg []byte, rr *dns.TSIG) error {
	expected, err := v.Generate(msg, rr)
	if err != nil {
		return err
	}
	actual, err := hex.DecodeString(rr.MAC)
	if err != nil || !crypto.ConstantTimeEqual(expected, actual) {
		return dns.ErrSig
	}
	return nil
}

var errInvalidReply = errors.New("rfc2136: incomplete or mismatched UPDATE reply")
var errReplySignature = errors.New("rfc2136: UPDATE reply signature could not be verified")

// RFC 2136 section 3.8 permits empty or echoed request sections. Servers
// also commonly echo only the zone. Check every declared record, including
// its exact wire boundary, before accepting the RCODE.
func parseUpdateReply(resp []byte, request *dns.Msg) (*dns.TSIG, int, error) {
	if len(resp) < 12 || len(resp) > 65535 || binary.BigEndian.Uint16(resp) != request.Id {
		return nil, 0, errInvalidReply
	}
	flags := binary.BigEndian.Uint16(resp[2:])
	if flags&(0x8000|0x7800|0x0200) != 0x8000|opcodeUpdate {
		return nil, 0, errInvalidReply
	}
	rcode := int(flags & 15)
	zoneCount, prerequisites := binary.BigEndian.Uint16(resp[4:]), binary.BigEndian.Uint16(resp[6:])
	updates, additional := binary.BigEndian.Uint16(resp[8:]), binary.BigEndian.Uint16(resp[10:])
	if zoneCount > 1 || prerequisites != 0 || updates > zoneCount || additional > 2 {
		return nil, 0, errInvalidReply
	}
	offset := 12
	if zoneCount != 0 {
		zone, n, err := dns.UnpackDomainName(resp, offset)
		if err != nil || n+4 > len(resp) || !strings.EqualFold(zone, request.Question[0].Name) ||
			binary.BigEndian.Uint16(resp[n:]) != dnsTypeSOA || binary.BigEndian.Uint16(resp[n+2:]) != dnsClassIN {
			return nil, 0, errInvalidReply
		}
		offset = n + 4
	}
	if updates != 0 {
		update, n, err := dns.UnpackRR(resp, offset)
		if err != nil || update == nil || !dns.IsDuplicate(request.Ns[0], update) || request.Ns[0].Header().Ttl != update.Header().Ttl {
			return nil, 0, errInvalidReply
		}
		offset = n
	}
	var sig *dns.TSIG
	for i := range additional {
		rr, n, err := dns.UnpackRR(resp, offset)
		if err != nil {
			return nil, 0, errInvalidReply
		}
		switch v := rr.(type) {
		case *dns.OPT:
			if i != 0 || v.Hdr.Name != "." {
				return nil, 0, errInvalidReply
			}
			rcode |= v.ExtendedRcode()
		case *dns.TSIG:
			if i != additional-1 || v.Hdr.Class != dnsClassANY || v.Hdr.Ttl != 0 {
				return nil, 0, errInvalidReply
			}
			sig = v
		default:
			return nil, 0, errInvalidReply
		}
		offset = n
	}
	if offset != len(resp) {
		return nil, 0, errInvalidReply
	}
	return sig, rcode, nil
}

// RFC 8945 sections 4.3.1 and 5.4 bind the answer to this particular
// update, including whether it was an addition or a deletion.
func (p *Provider) checkReply(query, resp []byte, id uint16) error {
	var request dns.Msg
	if err := request.Unpack(query); err != nil || request.Id != id || len(request.Question) != 1 || len(request.Ns) != 1 {
		return errInvalidReply
	}
	sig, rcode, err := parseUpdateReply(resp, &request)
	if err != nil {
		return err
	}
	if len(p.creds.Secret) > 0 {
		sent := request.IsTsig()
		if sent == nil || sig == nil || sig.OrigId != id || !strings.EqualFold(sent.Hdr.Name, sig.Hdr.Name) ||
			!strings.EqualFold(sent.Algorithm, sig.Algorithm) {
			return errReplySignature
		}
		// RFC 8945 section 5.3.2 allows these unsigned failures. Treat them
		// only as failures, never as proof that an update was applied.
		if rcode == dns.RcodeNotAuth && sig.MACSize == 0 && (sig.Error == dns.RcodeBadSig || sig.Error == dns.RcodeBadKey) {
			return &RcodeError{Code: rcode, KeyReading: p.keyReading}
		}
		if sig.MACSize == 0 || sig.TimeSigned == 0 || sig.Fudge == 0 || sig.Fudge > tsigFudge || sig.Error != 0 || sig.OtherLen != 0 {
			return errReplySignature
		}
		// The DNS library adjusts the header in place when removing the TSIG.
		if err := dns.TsigVerifyWithProvider(bytes.Clone(resp), updateVerifier{p.creds.Secret}, sent.MAC, false); err != nil {
			return errReplySignature
		}
	} else if sig != nil {
		return errReplySignature
	}
	if rcode != 0 {
		return &RcodeError{Code: rcode}
	}
	return nil
}
