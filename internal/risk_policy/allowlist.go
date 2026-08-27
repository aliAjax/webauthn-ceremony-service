package risk_policy

import (
	"errors"
	"strings"
	"sync"
	"time"
)

type AAGUIDPolicy struct {
	mu      sync.RWMutex
	allow   map[string]map[string]struct{}
	deny    map[string]map[string]struct{}
	updated map[string]time.Time
}

func NewAAGUIDPolicy() *AAGUIDPolicy {
	return &AAGUIDPolicy{allow: map[string]map[string]struct{}{}, deny: map[string]map[string]struct{}{}, updated: map[string]time.Time{}}
}
func (p *AAGUIDPolicy) Set(tenant string, allowed, denied []string, now time.Time) error {
	if tenant == "" {
		return errors.New("tenant_required")
	}
	a := map[string]struct{}{}
	d := map[string]struct{}{}
	for _, v := range allowed {
		v = normalize(v)
		if v != "" {
			a[v] = struct{}{}
		}
	}
	for _, v := range denied {
		v = normalize(v)
		if v != "" {
			d[v] = struct{}{}
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(a) > 0 {
		p.allow[tenant] = a
	}
	if len(d) > 0 {
		p.deny[tenant] = d
	}
	p.updated[tenant] = now
	return nil
}
func (p *AAGUIDPolicy) Evaluate(tenant, aaguid string) (bool, string) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	aaguid = normalize(aaguid)
	if a := p.allow[tenant]; len(a) > 0 {
		if _, ok := a[aaguid]; ok {
			return true, "allowed"
		}
	}
	if d := p.deny[tenant]; d != nil {
		if _, ok := d[aaguid]; ok {
			return false, "aaguid_denied"
		}
	}
	if p.allow[tenant] != nil && len(p.allow[tenant]) > 0 {
		return false, "aaguid_not_allowlisted"
	}
	return true, "allowed"
}
func (p *AAGUIDPolicy) LastUpdate(tenant string) time.Time {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.updated[tenant]
}
func normalize(v string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(v), "-", ""))
}
