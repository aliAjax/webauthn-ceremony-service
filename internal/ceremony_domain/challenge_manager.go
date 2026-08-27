package ceremony_domain

import (
	"crypto/subtle"
	"errors"
	"sync"
	"time"
)

type ChallengeManager struct {
	mu           sync.Mutex
	items        map[ChallengeID]Challenge
	maxPerTenant int
	clock        func() time.Time
}

func NewChallengeManager(max int, clock func() time.Time) *ChallengeManager {
	if max <= 0 {
		max = 10000
	}
	return &ChallengeManager{items: map[ChallengeID]Challenge{}, maxPerTenant: max, clock: clock}
}
func (c *ChallengeManager) now() time.Time {
	if c.clock != nil {
		return c.clock()
	}
	return time.Now().UTC()
}
func (c *ChallengeManager) Issue(tenant, user string, kind CeremonyKind, ttl time.Duration) (Challenge, error) {
	if ttl <= 0 || ttl > 24*time.Hour {
		return Challenge{}, errors.New("invalid_challenge_ttl")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	count := 0
	for _, v := range c.items {
		if string(v.TenantID) == tenant && v.Valid(c.now()) {
			count++
		}
	}
	if count >= c.maxPerTenant {
		return Challenge{}, errors.New("challenge_quota_exceeded")
	}
	v := NewChallenge(TenantID(tenant), UserID(user), kind, ttl, c.now())
	c.items[v.ID] = v
	return v, nil
}
func (c *ChallengeManager) Consume(id ChallengeID, raw []byte) (Challenge, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.items[id]
	if !ok {
		return Challenge{}, errors.New("challenge_not_found")
	}
	if subtle.ConstantTimeCompare(v.Value, raw) != 1 {
		return Challenge{}, errors.New("challenge_value_mismatch")
	}
	if e := v.Consume(c.now()); e != nil {
		return Challenge{}, e
	}
	c.items[id] = v
	return v, nil
}
func (c *ChallengeManager) Sweep() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	now := c.now()
	for id, v := range c.items {
		if !v.Valid(now) {
			delete(c.items, id)
			n++
		}
	}
	return n
}
func (c *ChallengeManager) Count(tenant string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	now := c.now()
	for _, v := range c.items {
		if string(v.TenantID) == tenant && v.Valid(now) {
			n++
		}
	}
	return n
}
