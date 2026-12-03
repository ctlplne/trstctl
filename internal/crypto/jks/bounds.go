// SPDX-License-Identifier: BUSL-1.1

package jks

import (
	"encoding/binary"
	"errors"
)

const (
	jksMagic      = 0xFEEDFEED
	jksMaxEntries = 4096
	jksMaxChain   = 64
	jksDigest     = 20
)

// checkJKSBounds walks a JKS structure before the keystore library sees it.
// The library allocates a buffer from every 32-bit length the file declares and
// pre-sizes each certificate chain from its declared count, so a few dozen bytes
// could ask for gigabytes. Every declared length must fit in the remaining input,
// and the entry and chain counts are capped as the JCEKS reader caps them. The
// walk never allocates from a declared value.
func checkJKSBounds(data []byte) error {
	if len(data) < 12+jksDigest {
		return errors.New("jks: keystore is truncated")
	}
	r := &jceksReader{b: data[:len(data)-jksDigest]}
	if r.u32() != jksMagic {
		return errors.New("jks: not a JKS keystore")
	}
	version := r.u32()
	if version != 1 && version != 2 {
		return errors.New("jks: unknown keystore version")
	}
	count := r.u32()
	if r.err != nil {
		return r.err
	}
	if count > jksMaxEntries {
		return errors.New("jks: keystore declares too many entries")
	}
	for i := uint32(0); i < count && r.err == nil; i++ {
		tag := r.u32()
		skipUTF(r)
		switch tag {
		case 1:
			r.skip(8)
			r.skip(int(min(uint64(r.u32()), uint64(len(data))+1))) // #nosec G115 -- clamped to the file length plus one (CWE-190)
			n := r.u32()
			if n > jksMaxChain {
				return errors.New("jks: key entry declares too long a certificate chain")
			}
			for j := uint32(0); j < n && r.err == nil; j++ {
				skipJKSCertificate(r, version)
			}
		case 2:
			r.skip(8)
			skipJKSCertificate(r, version)
		default:
			return errors.New("jks: unknown entry tag")
		}
	}
	if r.err != nil {
		return r.err
	}
	if r.off != len(r.b) {
		return errors.New("jks: keystore has bytes after its entries")
	}
	return nil
}

func skipUTF(r *jceksReader) {
	if b := r.take(2); b != nil {
		r.skip(int(binary.BigEndian.Uint16(b)))
	}
}

func skipJKSCertificate(r *jceksReader, version uint32) {
	if version == 2 {
		skipUTF(r)
	}
	r.skip(int(min(uint64(r.u32()), uint64(len(r.b))+1))) // #nosec G115 -- clamped to the file length plus one (CWE-190)
}
