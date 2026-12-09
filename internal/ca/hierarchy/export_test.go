// SPDX-License-Identifier: BUSL-1.1

package hierarchy

import cryptoca "trstctl.com/trstctl/internal/crypto/ca"

// CAOperationProbe counts calls to the real cryptographic operations in external integration tests.
type CAOperationProbe struct {
	newRoot            int
	createIntermediate int
	crossSign          int
}

func (p *CAOperationProbe) Install(m *Manager) {
	base := m.caOps
	m.caOps = caOperations{
		newRoot: func(spec cryptoca.CASpec) (*cryptoca.CA, error) {
			p.newRoot++
			return base.newRoot(spec)
		},
		createIntermediate: func(parent *cryptoca.CA, spec cryptoca.CASpec) (*cryptoca.CA, error) {
			p.createIntermediate++
			return base.createIntermediate(parent, spec)
		},
		crossSign: func(ca *cryptoca.CA, certDER []byte) ([]byte, error) {
			p.crossSign++
			return base.crossSign(ca, certDER)
		},
	}
}

func (p CAOperationProbe) Total() int {
	return p.newRoot + p.createIntermediate + p.crossSign
}
