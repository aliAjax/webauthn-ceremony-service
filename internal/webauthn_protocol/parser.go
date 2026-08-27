package webauthn_protocol

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/example/webauthn-ceremony-service/internal/cbor_codec"
)

var ErrProtocol = errors.New("webauthn_protocol_error")

type ClientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin,omitempty"`
}
type AuthenticatorData struct {
	RPIDHash      [32]byte
	Flags         byte
	SignCount     uint32
	AAGUID        [16]byte
	CredentialID  []byte
	CredentialKey cbor_codec.Value
	Raw           []byte
}

const (
	FlagUP = 1
	FlagUV = 4
	FlagAT = 64
	FlagED = 128
)

func ParseClientData(raw []byte) (ClientData, error) {
	var c ClientData
	if len(raw) > 64<<10 {
		return c, ErrProtocol
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, fmt.Errorf("client_data_json: %w", err)
	}
	if c.Type != "webauthn.create" && c.Type != "webauthn.get" {
		return c, fmt.Errorf("unexpected_type")
	}
	if c.Challenge == "" || c.Origin == "" {
		return c, ErrProtocol
	}
	return c, nil
}
func ParseAuthenticatorData(raw []byte) (AuthenticatorData, error) {
	var a AuthenticatorData
	a.Raw = append([]byte(nil), raw...)
	if len(raw) < 37 {
		return a, ErrProtocol
	}
	copy(a.RPIDHash[:], raw[:32])
	a.Flags = raw[32]
	a.SignCount = uint32(raw[33])<<24 | uint32(raw[34])<<16 | uint32(raw[35])<<8 | uint32(raw[36])
	off := 37
	if a.Flags&FlagAT != 0 {
		if len(raw) < off+18 {
			return a, ErrProtocol
		}
		copy(a.AAGUID[:], raw[off:off+16])
		off += 16
		ln := int(raw[off])<<8 | int(raw[off+1])
		off += 2
		if ln < 16 || ln > 4096 || len(raw) < off+ln {
			return a, ErrProtocol
		}
		a.CredentialID = append([]byte(nil), raw[off:off+ln]...)
		off += ln
		dec := cbor_codec.New(raw[off:])
		v, e := dec.Decode()
		if e != nil {
			return a, e
		}
		a.CredentialKey = v
	}
	return a, nil
}
func VerifyRPID(raw []byte, rpid string) error {
	sum := sha256.Sum256([]byte(strings.ToLower(rpid)))
	if len(raw) < 32 || string(sum[:]) != string(raw[:32]) {
		return fmt.Errorf("rp_id_hash_mismatch")
	}
	return nil
}
func VerifyChallenge(got string, want []byte) error {
	b, e := base64.RawURLEncoding.DecodeString(got)
	if e != nil {
		return ErrProtocol
	}
	if string(b) != string(want) {
		return fmt.Errorf("challenge_mismatch")
	}
	return nil
}
func VerifyOrigin(origin string, allowed []string) error {
	norm := strings.TrimRight(strings.ToLower(origin), "/")
	for _, v := range allowed {
		if norm == strings.TrimRight(strings.ToLower(v), "/") {
			return nil
		}
	}
	return fmt.Errorf("origin_not_allowed")
}
func RequireFlags(flags byte, uv bool) error {
	if flags&FlagUP == 0 {
		return fmt.Errorf("user_presence_required")
	}
	if uv && flags&FlagUV == 0 {
		return fmt.Errorf("user_verification_required")
	}
	return nil
}
