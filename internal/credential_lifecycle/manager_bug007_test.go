package credential_lifecycle

import (
	"testing"
	"time"
)

func TestLifecycleInvalidTransitionReturnsError(t *testing.T) {
	m := New()
	now := time.Unix(1000, 0)
	_, err := m.Bind(Device{ID: "d1", CredentialID: "c1", UserID: "u1", TenantID: "t1"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Suspend("d1", "actor", "reason", 1, now); err != nil {
		t.Fatal(err)
	}
	// Suspended -> Revoked is not allowed
	if _, err := m.Suspend("d1", "actor", "reason", 2, now); err == nil {
		t.Fatal("invalid transition should return error")
	}
}

func TestLifecycleDuplicateBindReturnsError(t *testing.T) {
	m := New()
	now := time.Unix(1000, 0)
	d := Device{ID: "d1", CredentialID: "c1", UserID: "u1", TenantID: "t1"}
	if _, err := m.Bind(d, now); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Bind(d, now); err == nil {
		t.Fatal("duplicate bind should return error")
	}
}
