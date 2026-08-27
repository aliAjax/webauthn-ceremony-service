package cose_crypto

import (
	"crypto/ecdsa"
)

func parseECDSAKey(pub *ecdsa.PublicKey) (Key, error) {
	return Key{}, ErrUnsupportedAlgorithm
}
