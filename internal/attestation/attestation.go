package attestation

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"

	"github.com/example/webauthn-ceremony-service/internal/cbor_codec"
	"github.com/example/webauthn-ceremony-service/internal/cose_crypto"
)

type Result struct {
	Format                  string
	Type                    string
	Trusted                 bool
	AAGUID                  string
	CertificateFingerprints []string
	Warnings                []string
}
type Input struct {
	Statement                cbor_codec.Value
	AuthData, ClientDataHash []byte
	CredentialKey            cose_crypto.Key
	Now                      time.Time
}
type Verifier interface {
	Format() string
	Verify(Input) (Result, error)
}
type Registry struct {
	mu        sync.RWMutex
	verifiers map[string]Verifier
}

func NewRegistry() *Registry {
	r := &Registry{verifiers: map[string]Verifier{}}
	r.Register(None{})
	r.Register(Packed{})
	return r
}
func (r *Registry) Register(v Verifier) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.verifiers[v.Format()] = v
}
func (r *Registry) Verify(format string, in Input) (Result, error) {
	r.mu.RLock()
	v, ok := r.verifiers[format]
	r.mu.RUnlock()
	if !ok {
		return Result{}, fmt.Errorf("unsupported_attestation_format: %s", format)
	}
	return v.Verify(in)
}

type None struct{}

func (None) Format() string { return "none" }
func (None) Verify(in Input) (Result, error) {
	if len(in.Statement.Map) != 0 {
		return Result{}, errors.New("none_attestation_statement_not_empty")
	}
	return Result{Format: "none", Type: "none", Trusted: false, Warnings: []string{"attestation_not_available"}}, nil
}

type Packed struct{}

func (Packed) Format() string { return "packed" }
func (Packed) Verify(in Input) (Result, error) {
	algv, ok := in.Statement.MapValue("alg")
	if !ok {
		return Result{}, errors.New("packed_alg_missing")
	}
	alg, e := algv.Int()
	if e != nil {
		return Result{}, e
	}
	sigv, ok := in.Statement.MapValue("sig")
	if !ok || sigv.Kind != 2 {
		return Result{}, errors.New("packed_signature_missing")
	}
	signed := append(append([]byte{}, in.AuthData...), in.ClientDataHash...)
	if x5c, ok := in.Statement.MapValue("x5c"); ok {
		return verifyX5C(int(alg), sigv.B, signed, x5c, in.Now)
	}
	if int(alg) != in.CredentialKey.Algorithm {
		return Result{}, errors.New("packed_algorithm_mismatch")
	}
	if e := cose_crypto.Verify(in.CredentialKey, sigv.B, signed); e != nil {
		return Result{}, e
	}
	return Result{Format: "packed", Type: "self", Trusted: false}, nil
}
func verifyX5C(alg int, sig, data []byte, x5c cbor_codec.Value, now time.Time) (Result, error) {
	if x5c.Kind != 4 || len(x5c.Array) == 0 || len(x5c.Array) > 8 {
		return Result{}, errors.New("invalid_x5c_chain")
	}
	certs := make([]*x509.Certificate, 0, len(x5c.Array))
	fps := make([]string, 0, len(x5c.Array))
	for _, v := range x5c.Array {
		if v.Kind != 2 || len(v.B) > 64<<10 {
			return Result{}, errors.New("invalid_x5c_certificate")
		}
		c, e := x509.ParseCertificate(v.B)
		if e != nil {
			return Result{}, e
		}
		certs = append(certs, c)
		sum := sha256.Sum256(v.B)
		fps = append(fps, fmt.Sprintf("%x", sum[:]))
	}
	leaf := certs[0]
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return Result{}, errors.New("attestation_certificate_expired")
	}
	if leaf.IsCA {
		return Result{}, errors.New("attestation_leaf_is_ca")
	}
	if e := verifySignature(leaf.PublicKey, alg, sig, data); e != nil {
		return Result{}, e
	}
	return Result{Format: "packed", Type: "basic", Trusted: false, CertificateFingerprints: fps, Warnings: []string{"trust_anchor_not_configured"}}, nil
}
func verifySignature(pub any, alg int, sig, data []byte) error {
	h := sha256.Sum256(data)
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		if alg != -7 {
			return errors.New("attestation_algorithm_key_mismatch")
		}
		var es struct{ R, S *big.Int }
		if _, e := asn1.Unmarshal(sig, &es); e != nil {
			return e
		}
		if !ecdsa.Verify(p, h[:], es.R, es.S) {
			return errors.New("attestation_signature_invalid")
		}
	case *rsa.PublicKey:
		if alg != -257 {
			return errors.New("attestation_algorithm_key_mismatch")
		}
		if e := rsa.VerifyPKCS1v15(p, crypto.SHA256, h[:], sig); e != nil {
			return errors.New("attestation_signature_invalid")
		}
	default:
		return errors.New("unsupported_attestation_public_key")
	}
	return nil
}
