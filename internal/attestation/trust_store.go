package attestation

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"
)

type TrustAnchor struct {
	ID          string    `json:"id"`
	TenantID    string    `json:"tenant_id"`
	AAGUID      string    `json:"aaguid"`
	Subject     string    `json:"subject"`
	Fingerprint string    `json:"fingerprint"`
	Certificate []byte    `json:"-"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	Enabled     bool      `json:"enabled"`
	Version     int64     `json:"version"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}
type TrustStore struct {
	mu      sync.RWMutex
	anchors map[string]TrustAnchor
	revoked map[string]time.Time
}

func NewTrustStore() *TrustStore {
	return &TrustStore{anchors: map[string]TrustAnchor{}, revoked: map[string]time.Time{}}
}
func (s *TrustStore) Put(v TrustAnchor, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v.ID == "" || v.TenantID == "" || len(v.Certificate) == 0 {
		return errors.New("invalid_trust_anchor")
	}
	sum := sha256.Sum256(v.Certificate)
	v.Fingerprint = hex.EncodeToString(sum[:])
	v.AAGUID = strings.ToLower(strings.ReplaceAll(v.AAGUID, "-", ""))
	if old, ok := s.anchors[v.ID]; ok {
		if old.Version != v.Version {
			return errors.New("trust_anchor_version_conflict")
		}
		v.Version++
	} else {
		v.Version = 1
		v.CreatedAt = now
		if !v.Enabled {
			v.Enabled = true
		}
	}
	v.UpdatedAt = now
	s.anchors[v.ID] = v
	return nil
}
func (s *TrustStore) Get(id string) (TrustAnchor, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.anchors[id]
	if !ok {
		return TrustAnchor{}, errors.New("trust_anchor_not_found")
	}
	v.Certificate = append([]byte(nil), v.Certificate...)
	return v, nil
}
func (s *TrustStore) Disable(id string, version int64, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.anchors[id]
	if !ok {
		return errors.New("trust_anchor_not_found")
	}
	if v.Version != version {
		return errors.New("trust_anchor_version_conflict")
	}
	v.Enabled = false
	v.Version++
	v.UpdatedAt = now
	s.anchors[id] = v
	return nil
}
func (s *TrustStore) RevokeFingerprint(fp string, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked[strings.ToLower(fp)] = at
}
func (s *TrustStore) IsTrusted(tenant, aaguid, fp string, now time.Time) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.revoked[strings.ToLower(fp)]; ok {
		return false
	}
	normAAGUID := strings.ToLower(strings.ReplaceAll(aaguid, "-", ""))
	for _, v := range s.anchors {
		if v.TenantID == tenant && v.Enabled && v.AAGUID == normAAGUID && v.Fingerprint == strings.ToLower(fp) && !now.Before(v.NotBefore) && !now.After(v.NotAfter) {
			return true
		}
	}
	return false
}
func (s *TrustStore) List(tenant string) []TrustAnchor {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []TrustAnchor{}
	for _, v := range s.anchors {
		if tenant == "" || v.TenantID == tenant {
			v.Certificate = nil
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}
func Fingerprint(cert []byte) string { sum := sha256.Sum256(cert); return hex.EncodeToString(sum[:]) }
