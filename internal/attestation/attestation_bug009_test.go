package attestation

import (
	"testing"
	"time"

	"github.com/example/webauthn-ceremony-service/internal/cbor_codec"
	"github.com/example/webauthn-ceremony-service/internal/cose_crypto"
)

func TestAttestationVerifyX5CRejectsEmptyChain(t *testing.T) {
	in := Input{
		Statement: cbor_codec.Mapping(
			cbor_codec.KV("alg", cbor_codec.Unsigned(7)),
			cbor_codec.KV("sig", cbor_codec.Bytes([]byte{0x01})),
			cbor_codec.KV("x5c", cbor_codec.Sequence()),
		),
		AuthData:       []byte("authdata"),
		ClientDataHash: []byte("clienthash"),
		CredentialKey:  cose_crypto.Key{Algorithm: -7},
		Now:            time.Unix(1000, 0),
	}
	if _, err := (Packed{}).Verify(in); err == nil {
		t.Fatal("empty x5c chain should be rejected")
	}
}
