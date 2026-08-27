package store

import (
	d "github.com/example/webauthn-ceremony-service/internal/ceremony_domain"
	"testing"
	"time"
)

func TestChallengeSingleConsumption(t *testing.T) {
	m := NewMemory()
	ch := d.NewChallenge("t", "u", d.Registration, time.Minute, time.Now())
	if e := m.SaveChallenge(ch); e != nil {
		t.Fatal(e)
	}
	if e := m.ConsumeChallenge(ch.ID, time.Now()); e != nil {
		t.Fatal(e)
	}
	if e := m.ConsumeChallenge(ch.ID, time.Now()); e == nil {
		t.Fatal("expected replay rejection")
	}
}
