package webauthn_protocol

import (
	"testing"
	"time"
)

func TestBuildCreationClonesExclude(t *testing.T) {
	exclude := []PublicKeyCredentialDescriptor{{Type: "public-key", ID: "aaaaaaaaaaaaaaaaaaaa"}}
	opts := BuildCreation([]byte("challenge"), RPIdentity{ID: "rp"}, UserIdentity{ID: "u"}, exclude, time.Minute, false, false)
	exclude[0].ID = "bbbbbbbbbbbbbbbbbbbb"
	if opts.Exclude[0].ID != "aaaaaaaaaaaaaaaaaaaa" {
		t.Fatal("Exclude should be cloned")
	}
}

func TestBuildRequestClonesAllow(t *testing.T) {
	allow := []PublicKeyCredentialDescriptor{{Type: "public-key", ID: "aaaaaaaaaaaaaaaaaaaa"}}
	opts := BuildRequest([]byte("challenge"), "rp", allow, time.Minute, false)
	allow[0].ID = "bbbbbbbbbbbbbbbbbbbb"
	if opts.Allow[0].ID != "aaaaaaaaaaaaaaaaaaaa" {
		t.Fatal("Allow should be cloned")
	}
}
