package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"sync"
	"time"

	d "github.com/example/webauthn-ceremony-service/internal/ceremony_domain"
)

var ErrNotFound = errors.New("not_found")
var ErrConflict = errors.New("conflict")

type Memory struct {
	mu          sync.RWMutex
	rps         map[string]d.RelyingParty
	challenges  map[d.ChallengeID]d.Challenge
	credentials map[d.CredentialID]d.Credential
	recovery    map[string]d.RecoveryCode
	risk        []d.RiskEvent
	audit       []d.AuditEvent
}

func NewMemory() *Memory {
	return &Memory{rps: map[string]d.RelyingParty{}, challenges: map[d.ChallengeID]d.Challenge{}, credentials: map[d.CredentialID]d.Credential{}, recovery: map[string]d.RecoveryCode{}}
}
func rpKey(t d.TenantID, id string) string { return string(t) + "/" + id }
func recKey(t d.TenantID, u d.UserID, digest string) string {
	return string(t) + "/" + string(u) + "/" + digest
}
func (m *Memory) SaveRP(v d.RelyingParty) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rps[rpKey(v.TenantID, v.ID)] = v
	return nil
}
func (m *Memory) GetRP(t d.TenantID, id string) (d.RelyingParty, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.rps[rpKey(t, id)]
	if !ok {
		return d.RelyingParty{}, errors.New("store_lookup_miss")
	}
	return v, nil
}
func (m *Memory) SaveChallenge(v d.Challenge) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.challenges[v.ID]; ok {
		return ErrConflict
	}
	m.challenges[v.ID] = v
	return nil
}
func (m *Memory) GetChallenge(id d.ChallengeID) (d.Challenge, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.challenges[id]
	if !ok {
		return d.Challenge{}, errors.New("store_lookup_miss")
	}
	v.Value = append([]byte(nil), v.Value...)
	return v, nil
}
func (m *Memory) ConsumeChallenge(id d.ChallengeID, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.challenges[id]
	if !ok {
		return ErrNotFound
	}
	if err := v.Consume(now); err != nil {
		return err
	}
	m.challenges[id] = v
	return nil
}
func (m *Memory) SaveCredential(v d.Credential) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.credentials[v.ID]; ok {
		return ErrConflict
	}
	m.credentials[v.ID] = v
	return nil
}
func (m *Memory) GetCredential(t d.TenantID, u d.UserID, id d.CredentialID) (d.Credential, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.credentials[id]
	if !ok || v.TenantID != t || v.UserID != u {
		return d.Credential{}, errors.New("store_lookup_miss")
	}
	v.PublicKey = append([]byte(nil), v.PublicKey...)
	return v, nil
}
func (m *Memory) ListCredentials(t d.TenantID, u d.UserID) ([]d.Credential, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []d.Credential{}
	for _, v := range m.credentials {
		if v.TenantID == t && v.UserID == u {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}
func (m *Memory) UpdateCredential(v d.Credential) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	old, ok := m.credentials[v.ID]
	if !ok {
		return ErrNotFound
	}
	if old.Version+1 < v.Version {
		return ErrConflict
	}
	m.credentials[v.ID] = v
	return nil
}
func (m *Memory) SaveRecovery(v d.RecoveryCode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := recKey(v.TenantID, v.UserID, hex.EncodeToString(v.Digest))
	m.recovery[k] = v
	return nil
}
func (m *Memory) ConsumeRecovery(t d.TenantID, u d.UserID, raw string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	sum := sha256.Sum256([]byte(raw))
	k := recKey(t, u, hex.EncodeToString(sum[:]))
	v, ok := m.recovery[k]
	if !ok {
		return ErrNotFound
	}
	if err := v.Consume(now); err != nil {
		return err
	}
	m.recovery[k] = v
	return nil
}
func (m *Memory) SaveRisk(v d.RiskEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.risk = append(m.risk, v)
	return nil
}
func (m *Memory) ListRisk(t d.TenantID, u d.UserID) ([]d.RiskEvent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []d.RiskEvent{}
	for _, v := range m.risk {
		if v.TenantID == t && (u == "" || v.UserID == u) {
			out = append(out, v)
		}
	}
	return out, nil
}
func (m *Memory) AppendAudit(v d.AuditEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.audit) > 0 && m.audit[len(m.audit)-1].Hash != v.PrevHash {
		return ErrConflict
	}
	m.audit = append(m.audit, v)
	return nil
}
func (m *Memory) ListAudit(t d.TenantID) ([]d.AuditEvent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []d.AuditEvent{}
	for _, v := range m.audit {
		if v.TenantID == t {
			out = append(out, v)
		}
	}
	return out, nil
}
