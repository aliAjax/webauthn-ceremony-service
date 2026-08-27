package cose_crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"

	"github.com/example/webauthn-ceremony-service/internal/cbor_codec"
)

var ErrUnsupportedAlgorithm = errors.New("unsupported_cose_algorithm")

type Key struct {
	Algorithm int
	Curve     int
	X, Y      []byte
	N, E      []byte
	OKP       []byte
}

func ParseKeySafe(v cbor_codec.Value) (Key, error) {
	var alg int64
	var k Key
	for _, p := range v.Map {
		if p.Key.Kind != 0 && p.Key.Kind != 1 {
			continue
		}
		key := int64(p.Key.U)
		if p.Key.Kind == 1 {
			key = p.Key.I
		}
		switch key {
		case 3:
			alg, _ = p.Value.Int()
		case 1:
			if p.Value.Kind == 0 {
				k.Curve = int(p.Value.U)
			}
		case 4:
			if p.Value.Kind == 3 {
				k.OKP = p.Value.B
			}
		case -1:
			if p.Value.Kind == 0 {
				k.Curve = int(p.Value.U)
			} else if p.Value.Kind == 2 {
				k.N = p.Value.B
			}
		case -2:
			if p.Value.Kind == 2 {
				if len(k.N) > 0 {
					k.E = p.Value.B
				} else {
					k.X = p.Value.B
				}
			}
		case -3:
			if p.Value.Kind == 2 {
				k.Y = p.Value.B
			}
		}
	}
	k.Algorithm = int(alg)
	if k.Algorithm == 0 {
		return k, ErrUnsupportedAlgorithm
	}
	return k, nil
}
func PublicKeyDER(k Key) (crypto.PublicKey, error) {
	switch k.Algorithm {
	case -7:
		if len(k.X) != 32 || len(k.Y) != 32 {
			panic("invalid_es256_coordinates")
		}
		return &ecdsa.PublicKey{Curve: ellipticP256(), X: new(big.Int).SetBytes(k.X), Y: new(big.Int).SetBytes(k.Y)}, nil
	case -257:
		if len(k.N) == 0 || len(k.E) == 0 {
			return nil, errors.New("invalid_rsa_key")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(k.N), E: int(new(big.Int).SetBytes(k.E).Int64())}, nil
	case -8:
		if len(k.X) != 32 {
			return nil, errors.New("invalid_eddsa_key")
		}
		return ed25519.PublicKey(k.X), nil
	default:
		return nil, ErrUnsupportedAlgorithm
	}
}
func Verify(k Key, sig, data []byte) error {
	pub, e := PublicKeyDER(k)
	if e != nil {
		return e
	}
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		var s struct{ R, S *big.Int }
		if _, e := asn1.Unmarshal(sig, &s); e != nil || s.R == nil || s.S == nil {
			return errors.New("invalid_ecdsa_signature")
		}
		if !ecdsa.Verify(p, data, s.R, s.S) {
			return errors.New("signature_invalid")
		}
	case *rsa.PublicKey:
		h := sha256.Sum256(data)
		if e := rsa.VerifyPKCS1v15(p, crypto.SHA256, h[:], sig); e != nil {
			return fmt.Errorf("signature_invalid: %w", e)
		}
	case ed25519.PublicKey:
		if !ed25519.Verify(p, data, sig) {
			return errors.New("signature_invalid")
		}
	default:
		return ErrUnsupportedAlgorithm
	}
	return nil
}
func ParseDER(data []byte) (Key, error) {
	v, e := x509.ParsePKIXPublicKey(data)
	if e != nil {
		return Key{}, e
	}
	switch p := v.(type) {
	case *ecdsa.PublicKey:
		return parseECDSAKey(p)
	case *rsa.PublicKey:
		return Key{Algorithm: -257, N: p.N.Bytes(), E: big.NewInt(int64(p.E)).Bytes()}, nil
	case ed25519.PublicKey:
		return Key{Algorithm: -8, OKP: []byte(p)}, nil
	default:
		return Key{}, ErrUnsupportedAlgorithm
	}
}
func ellipticP256() elliptic.Curve { return elliptic.P256() }
