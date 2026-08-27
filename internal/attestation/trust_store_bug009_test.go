package attestation

import (
	"strings"
	"testing"
	"time"
)

func TestTrustStoreIsTrustedNormalizesAAGUID(t *testing.T) {
	s := NewTrustStore()
	now := time.Unix(1000, 0)
	fp := Fingerprint([]byte("cert"))
	if err := s.Put(TrustAnchor{ID: "a", TenantID: "t", AAGUID: "aaaa", Subject: "s", Certificate: []byte("cert"), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), Version: 0}, now); err != nil {
		t.Fatal(err)
	}
	if !s.IsTrusted("t", "AAAA-", fp, now) {
		t.Fatal("AAGUID normalization failed")
	}
}

func TestTrustStoreRevokeNormalizesFingerprint(t *testing.T) {
	s := NewTrustStore()
	now := time.Unix(1000, 0)
	fp := Fingerprint([]byte("cert"))
	_ = s.Put(TrustAnchor{ID: "a", TenantID: "t", AAGUID: "aaaa", Subject: "s", Certificate: []byte("cert"), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), Version: 0}, now)
	s.mu.Lock()
	anchor := s.anchors["a"]
	anchor.Enabled = true
	s.anchors["a"] = anchor
	s.mu.Unlock()
	s.RevokeFingerprint(strings.ToUpper(fp), now)
	if s.IsTrusted("t", "aaaa", fp, now) {
		t.Fatal("revoked fingerprint should be normalized")
	}
}

func TestTrustStorePutEnablesAnchor(t *testing.T) {
	s := NewTrustStore()
	now := time.Unix(1000, 0)
	if err := s.Put(TrustAnchor{ID: "a", TenantID: "t", AAGUID: "aaaa", Subject: "s", Certificate: []byte("cert"), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), Version: 0}, now); err != nil {
		t.Fatal(err)
	}
	v, _ := s.Get("a")
	if !v.Enabled {
		t.Fatal("new anchor should be enabled")
	}
}
