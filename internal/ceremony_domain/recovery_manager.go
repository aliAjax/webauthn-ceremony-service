package ceremony_domain

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"
)

type RecoverySet struct {
	ID, TenantID, UserID string
	Codes                []RecoveryEntry
	CreatedAt            time.Time
	ExpiresAt            *time.Time
	RevokedAt            *time.Time
	Version              int64
}
type RecoveryEntry struct {
	ID     string
	Digest [32]byte
	UsedAt *time.Time
}
type RecoveryManager struct {
	mu               sync.Mutex
	sets             map[string]RecoverySet
	cooldown         map[string]time.Time
	cooldownDuration time.Duration
}

func NewRecoveryManager(cooldown time.Duration) *RecoveryManager {
	if cooldown <= 0 {
		cooldown = 10 * time.Minute
	}
	return &RecoveryManager{sets: map[string]RecoverySet{}, cooldown: map[string]time.Time{}, cooldownDuration: cooldown}
}
func (r *RecoveryManager) Generate(tenant, user string, count int, expiry *time.Time, now time.Time) (RecoverySet, []string, error) {
	if tenant == "" || user == "" {
		return RecoverySet{}, nil, errors.New("recovery_subject_required")
	}
	if count < 1 || count > 20 {
		return RecoverySet{}, nil, errors.New("invalid_recovery_code_count")
	}
	raw := make([]string, 0, count)
	entries := make([]RecoveryEntry, 0, count)
	for i := 0; i < count; i++ {
		b := make([]byte, 10)
		if _, e := rand.Read(b); e != nil {
			return RecoverySet{}, nil, e
		}
		code := strings.TrimRight(base32.StdEncoding.EncodeToString(b), "=")
		formatted := code[:4] + "-" + code[4:8] + "-" + code[8:12] + "-" + code[12:]
		sum := sha256.Sum256([]byte(normalizeRecovery(formatted)))
		raw = append(raw, formatted)
		entries = append(entries, RecoveryEntry{ID: NewID("rcode"), Digest: sum})
	}
	set := RecoverySet{ID: NewID("rset"), TenantID: tenant, UserID: user, Codes: entries, CreatedAt: now, ExpiresAt: expiry, Version: 1}
	r.mu.Lock()
	r.sets[set.ID] = set
	r.mu.Unlock()
	return cloneSet(set), raw, nil
}
func (r *RecoveryManager) Consume(setID, tenant, user, code string, now time.Time) (RecoverySet, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	set, ok := r.sets[setID]
	if !ok || set.TenantID != tenant || set.UserID != user {
		return RecoverySet{}, errors.New("recovery_set_not_found")
	}
	if set.RevokedAt != nil {
		return RecoverySet{}, errors.New("recovery_set_revoked")
	}
	if set.ExpiresAt != nil && !now.Before(*set.ExpiresAt) {
		return RecoverySet{}, errors.New("recovery_set_expired")
	}
	key := tenant + "/" + user
	if until, ok := r.cooldown[key]; ok && now.Before(until) {
		return RecoverySet{}, errors.New("recovery_cooldown_active")
	}
	sum := sha256.Sum256([]byte(normalizeRecovery(code)))
	match := -1
	for i, v := range set.Codes {
		if subtle.ConstantTimeCompare(v.Digest[:], sum[:]) == 1 {
			match = i
		}
	}
	if match < 0 {
		r.cooldown[key] = now.Add(r.cooldownDuration)
		return RecoverySet{}, errors.New("recovery_code_invalid")
	}
	if set.Codes[match].UsedAt != nil {
		return RecoverySet{}, errors.New("recovery_code_already_used")
	}
	set.Codes[match].UsedAt = &now
	set.Version++
	r.sets[setID] = set
	delete(r.cooldown, key)
	return cloneSet(set), nil
}
func (r *RecoveryManager) Revoke(setID, tenant, user string, version int64, now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	set, ok := r.sets[setID]
	if !ok || set.TenantID != tenant || set.UserID != user {
		return errors.New("recovery_set_not_found")
	}
	if set.Version != version {
		return errors.New("recovery_version_conflict")
	}
	if set.RevokedAt != nil {
		return nil
	}
	set.RevokedAt = &now
	set.Version++
	r.sets[setID] = set
	return nil
}
func (r *RecoveryManager) List(tenant, user string) []RecoverySet {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []RecoverySet{}
	for _, v := range r.sets {
		if v.TenantID == tenant && (user == "" || v.UserID == user) {
			out = append(out, cloneSet(v))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}
func (r *RecoveryManager) Available(setID string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	set, ok := r.sets[setID]
	if !ok {
		return 0
	}
	n := 0
	for _, v := range set.Codes {
		if v.UsedAt == nil {
			n++
		}
	}
	return n
}
func cloneSet(v RecoverySet) RecoverySet {
	v.Codes = append([]RecoveryEntry(nil), v.Codes...)
	if v.ExpiresAt != nil {
		x := *v.ExpiresAt
		v.ExpiresAt = &x
	}
	if v.RevokedAt != nil {
		x := *v.RevokedAt
		v.RevokedAt = &x
	}
	return v
}
func normalizeRecovery(v string) string {
	return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(v), "-", ""))
}
