// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/mlkem"
	"errors"
	"fmt"
)

// ML-KEM-768 and ML-KEM-1024 run on the Go standard library's implementation,
// which is part of the Go Cryptographic Module. In a FIPS build (GOFIPS140)
// these two therefore run inside the module the build pins, so they are the
// post-quantum algorithms a FIPS deployment may use. ML-KEM-512 is not in the
// module and stays on the other implementation, refused under FIPS.
const (
	mlkem768Name  Algorithm = "ML-KEM-768"
	mlkem1024Name Algorithm = "ML-KEM-1024"

	// MLKEMSeedSize is the size of an ML-KEM private key in seed form, the
	// "d || z" of FIPS 203. It is the only private form the module accepts.
	MLKEMSeedSize = mlkem.SeedSize
)

// ErrMLKEMNotInModule reports an ML-KEM parameter set the module does not hold.
var ErrMLKEMNotInModule = errors.New("crypto: this ML-KEM parameter set is not in the Go Cryptographic Module")

// MLKEMInModule reports whether algorithm is an ML-KEM parameter set that runs
// inside the Go Cryptographic Module.
func MLKEMInModule(algorithm Algorithm) bool {
	return algorithm == mlkem768Name || algorithm == mlkem1024Name
}

// MLKEMGenerateSeed creates a fresh key and returns its seed and its public
// encapsulation key. The caller owns seed and wipes it once it is in locked
// memory.
func MLKEMGenerateSeed(algorithm Algorithm) (seed, public []byte, err error) {
	switch algorithm {
	case mlkem768Name:
		key, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, nil, err
		}
		return key.Bytes(), key.EncapsulationKey().Bytes(), nil
	case mlkem1024Name:
		key, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, nil, err
		}
		return key.Bytes(), key.EncapsulationKey().Bytes(), nil
	default:
		return nil, nil, fmt.Errorf("%w (%s)", ErrMLKEMNotInModule, algorithm)
	}
}

// MLKEMPublicFromSeed returns the public encapsulation key of the key that seed
// expands to.
func MLKEMPublicFromSeed(algorithm Algorithm, seed []byte) ([]byte, error) {
	switch algorithm {
	case mlkem768Name:
		key, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return nil, err
		}
		return key.EncapsulationKey().Bytes(), nil
	case mlkem1024Name:
		key, err := mlkem.NewDecapsulationKey1024(seed)
		if err != nil {
			return nil, err
		}
		return key.EncapsulationKey().Bytes(), nil
	default:
		return nil, fmt.Errorf("%w (%s)", ErrMLKEMNotInModule, algorithm)
	}
}

// MLKEMEncapsulate makes a ciphertext and shared secret for a public
// encapsulation key. The module checks the key as FIPS 203 requires.
func MLKEMEncapsulate(algorithm Algorithm, public []byte) (ciphertext, sharedSecret []byte, err error) {
	switch algorithm {
	case mlkem768Name:
		key, err := mlkem.NewEncapsulationKey768(public)
		if err != nil {
			return nil, nil, err
		}
		sharedSecret, ciphertext = key.Encapsulate()
		return ciphertext, sharedSecret, nil
	case mlkem1024Name:
		key, err := mlkem.NewEncapsulationKey1024(public)
		if err != nil {
			return nil, nil, err
		}
		sharedSecret, ciphertext = key.Encapsulate()
		return ciphertext, sharedSecret, nil
	default:
		return nil, nil, fmt.Errorf("%w (%s)", ErrMLKEMNotInModule, algorithm)
	}
}

// MLKEMDecapsulate opens ciphertext with the key that seed expands to. The
// expanded key lives on the Go heap for the call only; the seed is the durable
// secret and stays in the caller's locked memory.
func MLKEMDecapsulate(algorithm Algorithm, seed, ciphertext []byte) ([]byte, error) {
	switch algorithm {
	case mlkem768Name:
		key, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return nil, err
		}
		return key.Decapsulate(ciphertext)
	case mlkem1024Name:
		key, err := mlkem.NewDecapsulationKey1024(seed)
		if err != nil {
			return nil, err
		}
		return key.Decapsulate(ciphertext)
	default:
		return nil, fmt.Errorf("%w (%s)", ErrMLKEMNotInModule, algorithm)
	}
}
