package webauthn_protocol

import (
	"crypto/sha256"
	"testing"
)

func TestRPIDAndFlags(t *testing.T) {
	s := sha256.Sum256([]byte("example.test"))
	if e := VerifyRPID(s[:], "example.test"); e != nil {
		t.Fatal(e)
	}
	if e := RequireFlags(FlagUP|FlagUV, true); e != nil {
		t.Fatal(e)
	}
}
